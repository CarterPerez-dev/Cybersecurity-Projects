# 02-ARCHITECTURE.md

# System Architecture

## High-Level Pipeline

The scanner follows a linear pipeline: CLI parses arguments, the engine orchestrates, scanners extract and detect, and reporters format output.

```
┌──────────────────────────────────────────────────────────┐
│                     CLI Layer (Typer)                     │
│                                                          │
│  dlp-scan file ./data -f json -o results.json            │
│  dlp-scan db postgres://user:pass@host/db                │
│  dlp-scan network capture.pcap                           │
│  dlp-scan report summary results.json                    │
└──────────────────────┬───────────────────────────────────┘
                       │
                       ▼
┌──────────────────────────────────────────────────────────┐
│                    ScanEngine                             │
│                                                          │
│  Loads config ─► Builds DetectorRegistry ─► Selects      │
│  scanner type ─► Runs scan ─► Routes to reporter         │
└──────────────────────┬───────────────────────────────────┘
                       │
          ┌────────────┼────────────┐
          ▼            ▼            ▼
┌──────────────┐ ┌──────────┐ ┌──────────────┐
│ FileScanner  │ │DBScanner │ │NetworkScanner│
│              │ │          │ │              │
│ Walk dirs    │ │ Schema   │ │ PCAP parse   │
│ Extract text │ │ introspect│ │ TCP reassembly│
│ Run detectors│ │ Sample   │ │ DNS exfil    │
│              │ │ rows     │ │ DPI protocol │
│              │ │ Detect   │ │ Entropy      │
│              │ │          │ │ Detect       │
└──────┬───────┘ └────┬─────┘ └──────┬───────┘
       │              │              │
       └──────────────┼──────────────┘
                      ▼
┌──────────────────────────────────────────────────────────┐
│                 DetectorRegistry                          │
│                                                          │
│  PatternDetector ─► ContextBoost ─► CooccurrenceBoost    │
│                                                          │
│  Rules: PII | Financial | Credentials | Health           │
└──────────────────────┬───────────────────────────────────┘
                       │
                       ▼
┌──────────────────────────────────────────────────────────┐
│                    Reporter Layer                         │
│                                                          │
│  ConsoleReporter ─► Rich tables with severity colors     │
│  JsonReporter    ─► Structured JSON with metadata        │
│  SarifReporter   ─► SARIF 2.1.0 for CI/CD pipelines     │
│  CsvReporter     ─► Flat CSV for compliance teams        │
└──────────────────────────────────────────────────────────┘
```

## Component Breakdown

### CLI Layer

**Purpose:** Parse command-line arguments, propagate global options, route to the correct scan command or report utility.

**Files:** `cli.py`, `commands/scan.py`, `commands/report.py`

The root Typer app in `cli.py` defines a callback that captures `--config`, `--verbose`, and `--version` into Click's context object. The scan commands (`file`, `db`, `network`) are defined in `commands/scan.py` and registered as top-level commands through a `register(app)` function that calls `app.command("file")(scan_file)` for each. This avoids nesting under a `scan` subgroup while keeping the command definitions in their own module.

The `report` subgroup is a separate Typer instance added via `app.add_typer(report_app, name="report")`. It provides `convert` (JSON to other formats) and `summary` (print Rich table from JSON results). Both read a JSON report back into a `ScanResult` and refuse a file that is not one.

### ScanEngine

**Purpose:** Single orchestration point that connects config to scanners to reporters.

**File:** `engine.py`

The engine takes a `ScanConfig` and constructs a `DetectorRegistry` by unpacking detection configuration into individual parameters:

```python
class ScanEngine:
    def __init__(self, config: ScanConfig) -> None:
        self._config = config
        detection = config.detection
        allowlist_vals = detection.allowlists.values
        self._registry = DetectorRegistry(
            enable_patterns=detection.enable_rules,
            disable_patterns=detection.disable_rules,
            allowlist_values=(
                frozenset(allowlist_vals)
                if allowlist_vals else None
            ),
            context_window_tokens=(
                detection.context_window_tokens
            ),
        )
```

The engine exposes `scan_files`, `scan_database`, and `scan_network`, each of which constructs the appropriate scanner, runs it, and returns a `ScanResult`. Report generation uses a `REPORTER_MAP` dict that maps format strings to reporter classes.

### DetectorRegistry

**Purpose:** Central hub that loads detection rules, filters them by enable/disable globs, and runs the full scoring pipeline against text.

**File:** `detectors/registry.py`

The registry loads all rules from four rule modules (PII, Financial, Credentials, Health), filters them using `fnmatch.fnmatch` against enable/disable patterns, and wraps the survivors in a `PatternDetector`. When `detect()` is called:

1. `PatternDetector` runs all regex patterns, validates matches with checksums (Luhn, Mod-97, Mod-11), and filters against the allowlist
2. `apply_context_boost` counts the words between each match and the nearest of its keywords and raises the score more the closer that keyword is
3. `_apply_cooccurrence_boost` adds a bonus when a different PII type appears within 500 characters

```
Text Input
    │
    ▼
┌─────────────────────────┐
│    PatternDetector       │
│                          │
│ For each rule:           │
│   regex.finditer(text)   │
│   ─► allowlist filter    │
│   ─► validator (Luhn,    │
│       Mod-97, SSN area)  │
│   ─► base_score + boost  │
└─────────┬───────────────┘
          │
          ▼
┌─────────────────────────┐
│    Context Boost         │
│                          │
│ Token window ±10 tokens  │
│ Nearest keyword wins     │
│ Distance-weighted boost  │
│ (0.05 to 0.35)           │
│ + checksum boost that    │
│   waited for a keyword   │
└─────────┬───────────────┘
          │
          ▼
┌─────────────────────────┐
│   Co-occurrence Boost    │
│                          │
│ Different rule_ids       │
│ within 500 chars ─► +0.15│
└─────────┬───────────────┘
          │
          ▼
     DetectorMatch[]
```

The registry only handles text. The network scanner also has findings of its own, for DNS tunneling, encoded payloads, and high-entropy streams. It asks `is_enabled(rule_id)` for each of them, so `enable_rules` and `disable_rules` cover those too.

### Scanners

**Purpose:** Each scanner handles a different scan surface (files, databases, network) and converts raw data into text that the DetectorRegistry can process.

**Files:** `scanners/file_scanner.py`, `scanners/db_scanner.py`, `scanners/network_scanner.py`

All scanners follow the same `Scanner` protocol: a `scan(target: str) -> ScanResult` method. They share a common flow: iterate over targets, extract text, run detection, convert the matches of a text to findings via `matches_to_findings` in `scoring.py` (which handles the report thresholds, severity classification, compliance lookup, remediation, and redaction in one call), and aggregate into a `ScanResult`.

What gets reported is decided by one `ReportPolicy` object, which each scanner builds from the config. That keeps a setting like `min_confidence` or `redaction_style` from meaning one thing for files and another for captures.

**FileScanner** walks a directory tree, applies extension and exclusion filters, dispatches each file to the appropriate extractor based on extension, and runs the detector on each `TextChunk`. The extension-to-extractor mapping is built once by `_build_extension_map`, which iterates over all extractor instances and indexes by their `supported_extensions`. A file only counts as scanned once it was read to the end. Links to files are followed, links to folders are not.

The filters are for the files that a scan finds by itself. What you name on the command line is read even if a pattern matches it, and patterns are never compared with the path above the scanned folder. Otherwise a scan of `node_modules/left-pad` would skip every file and look clean. A named file whose type no extractor knows is read as text, unless it is binary.

**DatabaseScanner** connects via URI scheme detection (postgres, mysql, mongodb, sqlite), introspects the schema, samples rows using database-native sampling (TABLESAMPLE BERNOULLI for PostgreSQL, RAND() for MySQL, $sample for MongoDB), and scans each value as `column: value`, so that the column name counts as context.

A column is left out only if its type cannot hold an identifier, such as a date, a boolean, a UUID, or raw bytes. The types are listed in `SKIPPED_DB_COLUMN_TYPES_PG` and `SKIPPED_DB_COLUMN_TYPES_MYSQL` in `constants.py`. A list of the types to read would be shorter, but it would leave out card numbers stored as `bigint` or `numeric`, and every text type that an extension adds, like `citext`. SQLite treats a declared type as a hint and stores text in any column, so there only BLOB columns are left out. In a MongoDB collection, all fields of a document except `_id` are read, however deep they are nested.

Two things can make a PostgreSQL table look empty although it is not. A 5% sample of 20 rows often contains none of them, so if the sample has fewer than 100 rows (`MIN_DB_SAMPLE_ROWS`), the table is read from its start instead. And with row-level security, the server leaves out the rows that the account may not see, without an error. The scanner asks the server for this with `row_security_active` and reports such a table as not fully scanned.

PostgreSQL tables are scanned in all schemas except the system ones, and a table outside `public` is reported as `schema.table`.

A whole database can look empty as well, and the scanner must not call it clean:

- PostgreSQL leaves the tables out of `information_schema` that the account has no privileges for. The scanner lists them from `pg_catalog` instead, where every account can see them, and each one that it may not read becomes an error
- MySQL and MongoDB accept a URI without a database name, and then there are no tables. `database_name` raises an error for it
- MongoDB creates a database when something is stored in it. For the server, a mistyped name is a database that is still empty
- SQLite creates a file that does not exist. `sqlite_file` checks for it first

If no table is left to scan, for one of these reasons or because of the table filters, the result has an error that says so.

Table and column names cannot be bound as query parameters, and whoever can create a table in the scanned database chooses them. They are untrusted input, so `quote_identifier` escapes them before they go into a query. As a second layer, PostgreSQL and MySQL run the queries in read-only mode.

SQLite files are opened read-only too, because just opening one can change it. If a program crashed while it was writing, the next one to open the database rolls the change back. A scanner should leave evidence like that alone, so it reports the file as not scanned. `read_only_source` handles one more case. A database in WAL mode has a `-wal` file next to it while it is open, and SQLite would create one for a reader too. If there is none, no program uses the database, and `immutable=1` tells SQLite that it can do without.

**NetworkScanner** reads PCAP files via `read_pcap`, feeds packets into a `FlowTracker` for TCP reassembly, and processes DNS traffic inline through `parse_dns` and `DnsExfilDetector`. Each packet payload is also checked by `detect_base64_payload` for encoded data. After packet iteration, the scanner reassembles what each side of a flow sent and identifies the application protocol via `identify_protocol`. Encrypted TLS and SSH streams are skipped. `split_http` finds every HTTP message in the rest, since one connection usually carries many, and decompresses the bodies. Detection runs on the URI, the headers with credentials, and the body of each message, and on everything that is not HTTP as UTF-8 text. The raw bytes of a TCP stream that is not recognized also go through the `EntropyDetector`, which reports encrypted or compressed data on a connection that is neither TLS nor SSH.

### Extractors

**Purpose:** Convert binary and structured file formats into uniform `TextChunk` objects that carry both the extracted text and a `Location` describing where it came from.

**Files:** `extractors/plaintext.py`, `extractors/pdf.py`, `extractors/office.py`, `extractors/structured.py`, `extractors/archive.py`, `extractors/email.py`, `extractors/members.py`, `extractors/tables.py`, `extractors/values.py`

All extractors implement the `Extractor` protocol: `extract(source) -> Iterator[TextChunk]` and `supported_extensions -> frozenset[str]`. A `Source` is an open file together with its location. The file can be on disk or in memory, so an extractor does not need to know whether it reads a report from a folder or one that was inside an archive.

```
┌───────────────────────────────────────────────┐
│              Extractor Protocol                │
│  extract(source) -> Iterator[TextChunk]       │
│  supported_extensions -> frozenset[str]        │
└───────────────────────────────────────────────┘
         │
    ┌────┴────┬──────────┬──────────┬──────┐
    ▼         ▼          ▼          ▼      ▼
Plaintext   PDF      Office   Structured  Archive
.txt .log  .pdf    .docx     .csv .json  .zip
.cfg .py           .xlsx     .xml .yaml  .tar.gz
.html .md          .xls      .parquet    .tar.bz2
.ts .go                      .avro
...                          .tsv
```

Extractors are generators. They yield a chunk as soon as it is read, and they raise if any part of the file cannot be read. By the time an extractor raises, everything it yielded before has been scanned, so a PDF with a damaged page still has its other pages checked, and the damaged one is reported.

The `PlaintextExtractor` chunks files into 500-line blocks to keep memory bounded, and tables (CSV, TSV, XLSX, XLS) are read 500 rows at a time. If the lines are long, a chunk ends sooner, once it has a million characters. A PDF yields one chunk per page. A DOCX file yields one chunk for the whole document, with its headers, footers, comments, notes, and text boxes, which Word stores apart from the main text. An XLSX file yields its cells sheet by sheet, and then its comments and text boxes. Of the older XLS format, only the cells are read. JSON, YAML, and XML files that do not parse are scanned as plain text, because a broken file leaks just as much as a valid one.

Tables pass through `label_rows` in `extractors/tables.py`, which writes the column heading in front of every cell:

```
name,ssn                  name | ssn
Ann Lee,456-78-9012  ─►   name: Ann Lee | ssn: 456-78-9012
```

It looks for the headings in the first 20 rows, because the first row of a spreadsheet is often a title.

JSON, YAML, Parquet, and Avro files pass through `label_values` in `extractors/values.py`, which does the same for nested documents:

```
{"employee": {"ssn": 456789012}}  ─►   employee/ssn: 456789012
```

Archives and emails contain files of their own. `MemberExtractor` in `extractors/members.py` hands each of them to the extractor for its extension, so a PDF attached to an email in a ZIP file is read like any other PDF, and the finding names the whole way to it: `backup.zip!mail.eml!report.pdf`. A file of an unknown type is read as text if it looks like text. What is nested deeper than three levels is not read, and the scan reports that. The files are never written to disk, where a copy of the data could be left behind.

Many emails say the same thing twice, in plain text and in HTML, and Outlook can add a version in RTF. In others, the plain text is only a note that the message is in HTML. Every version is therefore a chunk of its own, and a value that is reported from one version is not reported again from the next.

`ExpansionLimit` in `limits.py` guards against zip bombs, and against other files that are small on disk and huge in memory. Whatever comes out of one file, nested archives included, may add up to 100 times the size of that file, or to 1 MB if that is more. Files in an archive and the parts of a DOCX or XLSX file are loaded as a whole, so together they may not exceed 200 MB either. The sheets of a workbook are read row by row and can be larger. Files in an archive that are encrypted or larger than 50 MB are skipped and reported.

A file does not have to be an archive to expand. A million cells of a workbook, or rows of a Parquet file, can share one long text that is stored once. A YAML file can repeat a value by its name, and a PDF can draw the same block of text many times. The text of all cells, values, and pages counts towards the limit for that reason. Of the labels in front of the values, only what goes beyond 100 characters counts, because in a table of small numbers they are most of the text.

Some libraries load a large piece of a file at once, so that piece is measured first:

| Format | Loaded at once | Not read, and reported, if |
|--------|----------------|----------------------------|
| XLSX | One row of a sheet | A sheet has more rows or columns than Excel allows |
| PDF | One page | The page shows more than a million characters |
| Parquet | Up to 5,000 rows | They or their row group would expand past the limit |
| Avro | One block | It would expand past the limit |

One case is only noticed when it is loaded. A Parquet file does not say in advance how many items the lists in a column have.

### Reporters

**Purpose:** Take a `ScanResult` and serialize it into the requested output format.

**Files:** `reporters/console.py`, `reporters/json_report.py`, `reporters/sarif.py`, `reporters/csv_report.py`

Each reporter has a `generate(result) -> str` method. The `ConsoleReporter` also has a `display(result)` method for Rich-formatted terminal output with severity-colored tables.

The JSON reporter outputs a structured document with `scan_metadata`, `findings`, and `summary` sections. The SARIF reporter produces a SARIF 2.1.0 document with `tool.driver.rules`, mapping severity levels through `SARIF_SEVERITY_MAP` (critical/high to "error", medium to "warning", low to "note"). The CSV reporter flattens findings into rows. A spreadsheet runs a cell that starts with `=`, `+`, `-`, or `@` as a formula, and a snippet can start with text from the scanned file, so `_quote_formula` puts a single quote in front of such cells.

A report on a scan that failed must not look like one on a scan that found nothing. The console prints "incomplete" and the errors instead of "clean". SARIF has a place for this as well: `invocations` says whether the scan was successful, with one notification for each error. A CSV file only has rows for findings, so the errors of a CSV report are on stderr only.

What SARIF has no field for goes into `logicalLocations`: the sheet, table, column, page, packet, or flow of a finding. JSON and CSV have a field for each, and the console writes them below the file name.

Every reporter returns text that can be written as UTF-8. File names on Linux are arbitrary bytes, and a JSON string can hold half of a surrogate pair, so `encodable` in `reporters/base.py` escapes what UTF-8 cannot represent. One odd file name must not cost you the report on everything else.

The console needs more care, because file names and snippets come from the scanned data and a terminal obeys what is in them. `printable` in `reporters/base.py` spells out control characters, so an escape sequence in a file name cannot clear the screen or fake a line of the report. Rich has a syntax of its own, where `[/red]` ends a color, so the reporter wraps scanned text in `Text`, which is never parsed.

## Data Models

### Core Models

```python
@dataclass(frozen=True, slots=True)
class Location:
    source_type: str
    uri: str
    line: int | None = None
    column: int | None = None
    page: int | None = None
    sheet_name: str | None = None
    table_name: str | None = None
    column_name: str | None = None
    packet: int | None = None
    flow: str | None = None


@dataclass(slots=True)
class Finding:
    finding_id: str
    rule_id: str
    rule_name: str
    severity: Severity
    confidence: float
    location: Location
    redacted_snippet: str
    compliance_frameworks: list[str]
    remediation: str
    detected_at: datetime


@dataclass(slots=True)
class ScanResult:
    scan_id: str
    tool_version: str
    scan_started_at: datetime
    scan_completed_at: datetime | None
    targets_scanned: int
    findings: list[Finding]
    errors: list[str]
```

`Location` is frozen because it represents a fact about where something was found. `Finding` is mutable because fields like `finding_id` and `detected_at` get defaults from factory functions. `ScanResult` aggregates findings and provides computed properties (`findings_by_severity`, `findings_by_rule`, `findings_by_framework`) that group counts for summary reporting.

The `TextChunk` dataclass carries extracted text paired with its `Location`, forming the bridge between extractors and detectors. The location of a chunk is the place of its first character. A chunk can be 500 lines long, so `LineIndex` in `scoring.py` counts the lines up to each match, and the finding names the line of the match. `is_other_version` marks a chunk that is another version of the text before it.

A field stays empty where it would be wrong. A page of a PDF is a page and not a line. A cell of a CSV file has a line, but no column, because the chunk has the headings in it and the file does not. JSON, YAML, and XML files are read as a tree of values, and nothing in it says where a value was, so their findings only name the file.

### Detection Models

```python
@dataclass(frozen=True, slots=True)
class DetectionRule:
    rule_id: str
    rule_name: str
    pattern: re.Pattern[str]
    base_score: float
    context_keywords: list[str]
    validator: Callable[[str], bool] | None
    boost_needs_context: bool
    compliance_frameworks: list[str]


@dataclass(frozen=True, slots=True)
class DetectorMatch:
    rule_id: str
    rule_name: str
    start: int
    end: int
    matched_text: str
    score: float
    context_keywords: list[str]
    compliance_frameworks: list[str]
    boost_needs_context: bool
    pending_boost: float
```

`DetectionRule` is a specification: the regex pattern to match, the base confidence score, optional checksum validator, and context keywords. `DetectorMatch` is a result: what was found, where in the text, and the current score after validation. The `score` field gets modified through the boost pipeline (context, co-occurrence) before being mapped to a `Severity` level and placed into a `Finding`.

`boost_needs_context` marks rules for numbers that mean little without a label. Too many ordinary numbers pass their validator, or they have none. Their checksum boost waits in `pending_boost` and is only added once a context keyword is found. Without one, a finding nearby does not lift them over the reporting threshold either.

## Configuration Architecture

```
┌────────────────────────────────────────────┐
│            .dlp-scanner.yml                │
│                                            │
│  scan:                                     │
│    file: { max_file_size_mb, recursive }   │
│    database: { sample_percentage }         │
│    network: { max_packets }                │
│  detection:                                │
│    min_confidence, enable_rules,           │
│    disable_rules, allowlists               │
│  compliance: { frameworks }                │
│  output: { format, redaction_style }       │
│  logging: { level, json_output }           │
└────────────────┬───────────────────────────┘
                 │
                 ▼
┌────────────────────────────────────────────┐
│         load_config(path) -> ScanConfig    │
│                                            │
│  1. Take the CLI --config file, or search: │
│     .dlp-scanner.yml                       │
│     .dlp-scanner.yaml                      │
│     ~/.dlp-scanner.yml                     │
│  2. Parse YAML via ruamel.yaml             │
│  3. Validate with Pydantic 2.x models      │
│  4. Return ScanConfig with defaults        │
└────────────────┬───────────────────────────┘
                 │
                 ▼
   _run_scan() applies the CLI options on top
```

Every configuration value has a constant default defined in `constants.py`. The Pydantic models in `config.py` use these constants as field defaults, so a completely empty config file produces a working scanner. Constrained-choice fields (`severity_threshold`, `format`, `redaction_style`) use `Literal` types defined in `constants.py` (e.g., `Literal["critical", "high", "medium", "low"]`), so Pydantic rejects invalid values at parse time rather than silently accepting a typo. The config loader uses `ruamel.yaml` (not PyYAML) because it handles YAML 1.2, where `no` and `off` are plain words.

Names are checked as strictly as values. Every section inherits from `ConfigSection`, which forbids settings it does not know. Without that, `redaction_stile: full` would load without a word and the report would still be written with partial redaction. A `--config` file that does not exist is an error for the same reason.

`logging.level` has no default value. As long as it is empty, console reports log progress and machine-readable reports only log warnings. `--verbose` logs everything in both cases.

The YAML structure uses a `scan:` top-level key to group scanner-specific config, while `detection:`, `compliance:`, `output:`, and `logging:` sit at root level. This mirrors how users think about configuration: "how to scan" vs. "what to detect" vs. "how to report".

## Data Flow: File Scan

Step-by-step walkthrough of `dlp-scan file ./data -f json`:

```
1. Typer parses args
   └─► main() callback stores config_path="" and verbose=False in ctx.obj

2. scan_file() receives ctx, target="./data", format="json"
   └─► _run_scan() validates format, loads config, sets logging to WARNING
       (whatever reads a JSON report has no use for progress messages)

3. ScanEngine(config) constructs DetectorRegistry
   └─► Registry loads 31 rules from PII/Financial/Credential/Health modules
   └─► Filters through enable_rules=["*"], disable_rules=[]

4. engine.scan_files("./data")
   └─► FileScanner.scan() creates ScanResult, walks directory

5. For each file below ./data:
   └─► Check path against exclude_patterns (excluded folders are not entered)
   └─► Check extension against include_extensions
   └─► Check file size against max_file_size_mb
   └─► Select extractor by extension (e.g. .csv -> CsvExtractor)
   └─► open_source(path) opens the file as a Source
   └─► extractor.extract(source) yields TextChunk objects

6. For each TextChunk:
   └─► registry.detect(chunk.text) -> list[DetectorMatch]
       ├─► PatternDetector: regex match + allowlist + validator
       ├─► apply_context_boost: keyword proximity scoring
       └─► _apply_cooccurrence_boost: multi-PII bonus
   └─► matches_to_findings(matches, text, location, policy, other_versions)
       ├─► policy.select(matches): allowlisted domains, score, severity
       ├─► Leave out what another version of the text has reported
       ├─► Redactor(text, positions of all matches, style)
       └─► For each match that is reported:
           ├─► LineIndex.locate(match.start) -> Location
           ├─► score_to_severity(match.score) -> Severity
           ├─► redactor.snippet(match.start, match.end) -> snippet
           ├─► _frameworks(match, policy) -> compliance list
           └─► get_remediation_for_rule(match.rule_id) -> guidance string
   └─► Add the findings to ScanResult

7. Back in _run_scan():
   └─► engine.generate_report(result)
   └─► JsonReporter().generate(result) -> JSON string
   └─► typer.echo(output) -> stdout
   └─► Exit with 1 if ScanResult.errors is not empty
```

## Design Patterns

### Protocol-Based Polymorphism

The codebase uses Python's `typing.Protocol` instead of abstract base classes for extension points. The `Extractor`, `Scanner`, and `Detector` protocols define structural interfaces without requiring inheritance.

```python
class Extractor(Protocol):
    def extract(self, source: Source) -> Iterator[TextChunk]: ...

    @property
    def supported_extensions(self) -> frozenset[str]: ...
```

Any class with matching method signatures satisfies the protocol. This means you can add a new extractor (say, for .pptx files) without importing the base module. The type checker verifies compliance; the runtime never checks inheritance.

**Why not ABCs:** Abstract base classes force an import dependency and mandate `super().__init__()` chains. Protocols are lighter and match Python's duck typing philosophy. Since extractors are stateless (no shared state or lifecycle), there is nothing an ABC would provide beyond the type contract.

### Registry Pattern

The `DetectorRegistry` centralizes rule management: loading, filtering, and execution. Individual rule modules (pii.py, financial.py, credentials.py, health.py) each export a list of `DetectionRule` objects. The registry merges them into `ALL_RULES`, applies glob filtering, and wraps the result in a `PatternDetector`.

This keeps rule definitions declarative. Adding a new rule is a matter of appending a `DetectionRule` to the appropriate list. The registry handles filtering and execution without rule authors needing to understand the scoring pipeline.

### Command Registration Pattern

CLI commands are defined in `commands/scan.py` as plain functions and registered on the root app through a `register(app)` function:

```python
def register(app: typer.Typer) -> None:
    app.command("file")(scan_file)
    app.command("db")(scan_db)
    app.command("network")(scan_network)
```

This achieves top-level commands (`dlp-scan file`, not `dlp-scan scan file`) while keeping the command logic out of `cli.py`. The `_run_scan` helper deduplicates the shared logic (config loading, format validation, output routing) across all three scan types.

## Compliance Mapping

The compliance module maps rule IDs to regulatory frameworks and remediation guidance using two static dictionaries:

```
RULE_FRAMEWORK_MAP: rule_id -> [frameworks]
RULE_REMEDIATION_MAP: rule_id -> guidance string
```

Rule IDs match actual detection rules (e.g., `FIN_CREDIT_CARD_VISA`, `FIN_CREDIT_CARD_MC`, not a generic `FIN_CREDIT_CARD`). Network exfiltration indicators (`NET_DNS_EXFIL_*`, `NET_ENCODED_*`) are also mapped. Every rule has a remediation entry with specific guidance text; unknown rules fall back to a generic default.

When a `DetectorMatch` is converted to a `Finding` via `matches_to_findings` in `scoring.py`, the function calls `get_frameworks_for_rule` and `get_remediation_for_rule` to decorate the finding with compliance metadata. If the detection rule itself also carries `compliance_frameworks`, both sets are merged. Frameworks that are not listed under `compliance.frameworks` in the config are left out.

This design keeps detection rules independent of compliance logic. The PII module does not need to know that HIPAA cares about SSNs. The compliance module owns that mapping, and it can be updated independently when regulations change.

## Redaction Pipeline

```
text and the positions of all its matches
     │
     ▼
 Redactor.snippet()
     │
     ▼
 style == "full"?  ─yes─►  [REDACTED], nothing else
     │ no
     ▼
 style == "none"?  ─yes─►  raw value with raw context
     │ no
     ▼
 _partial_redact(value)
     │
     ├─ 9+ digit number  ─►  *******9012  (mask all but last 4)
     ├─ email address    ─►  j***@corp.org
     └─ generic string   ─►  keep last 25%, or nothing up to 8 chars
     │
     ▼
 _mask_values(text, positions)
     │
     ├─ every other match                      ─►  ****
     └─ every word with a digit or an @,
        or of 16 or more chars                 ─►  ****
     │
     ▼
 ±20 chars context  ─►  "Employee SSN: *******9012 for review"
```

A `Redactor` is built once per text and knows the positions of all matches, because the 20 characters around one value often hold the next one. In a CSV row the card number comes right after the SSN. Redacting one match at a time would mask the SSN and print the card number next to it.

Partial redaction is the default because it gives analysts enough to identify the data type and triage priority without exposing the full sensitive value. PCI-DSS allows the last 4 digits of a card number on a receipt, so partial redaction of card numbers is compliant. It has no rule for SSNs, and there the last 4 digits are still personal data.

## Network Analysis Architecture

```
┌────────────────────────────────────────────┐
│              PCAP File                     │
│  (.pcap or .pcapng)                        │
└────────────────┬───────────────────────────┘
                 │
                 ▼
┌────────────────────────────────────────────┐
│            pcap.read_pcap()                │
│                                            │
│  dpkt.pcap.UniversalReader                 │
│  Pick a decoder by link type               │
│  Parse frame -> IPv4/IPv6 -> TCP/UDP       │
│  Yield PacketInfo(src_ip, dst_ip,          │
│       src_port, dst_port, payload,         │
│       tcp_seq, tcp_flags)                  │
└────────────────┬───────────────────────────┘
                 │
         ┌───────┴───────┐
         ▼               ▼
┌─────────────┐  ┌───────────────┐
│FlowTracker  │  │DnsExfilDetector│
│             │  │               │
│Track by     │  │Label length   │
│5-tuple key  │  │check (>50)    │
│             │  │               │
│Reassemble   │  │Subdomain      │
│each side    │  │entropy (>4.0) │
│by seq num   │  │               │
│             │  │QNAME length   │
│Dedup retx   │  │check (>100)   │
└──────┬──────┘  │               │
       │         │Hex digits     │
       ▼         │check (>32)    │
┌─────────────┐  │               │
│Protocol ID  │  │TXT volume     │
│(DPI)        │  │ratio check    │
│             │  └───────┬───────┘
│HTTP: method │          ▼
│  prefix     │  ExfilIndicator[]
│TLS: record  │
│  header     │
│SSH: SSH-    │
│SMTP: 220    │
└──────┬──────┘
       │
       ├─► Raw bytes of an unknown TCP stream
       │   sent to EntropyDetector
       ▼
  Reassembled text
  sent to DetectorRegistry
```

What a captured frame starts with depends on the interface. A network card delivers Ethernet frames, a VPN tunnel bare IP packets, and `tcpdump -i any` frames with a header that only Linux has. The capture file names this as its link type, and a decoder that expects something else finds no IP packet in any frame. `read_pcap` therefore picks the decoder by link type. A PCAPNG file can hold packets from several interfaces, and names the link type of each. If a link type is not supported, or if no frame holds TCP or UDP, the capture is reported as not fully scanned and not as clean.

The flow tracker creates bidirectional flow keys by sorting the forward and reverse 5-tuples, so `(A, B, 80, 12345, tcp)` and `(B, A, 12345, 80, tcp)` map to the same flow. The protocol is part of the key because TCP and UDP ports are independent, so the same two hosts can use the same two port numbers for a flow of each. TCP reassembly sorts segments by sequence number and deduplicates retransmissions. Without reassembly, a credit card number split across two TCP segments would be missed.

Reassembly happens separately for the two sides of a flow. Client and server each start counting from a random number of their own, so sorting all segments of a conversation by sequence number would shuffle the reply into the request. `reassemble_sides` returns one byte stream per sender, and each is identified and scanned by itself. That is also how a finding knows the direction of the data. Its `flow` starts with the sender, as in `10.0.0.5:40000 -> 93.184.216.34:80`. A finding about a single packet has its number as well, which is the one Wireshark shows.

An `ExfilIndicator` carries its evidence twice: as it was captured, and in a redacted form. The captured form can be the stolen data itself, so reports only show it with `redaction_style: none`.

The DNS exfiltration detector runs independently of the regex-based detectors. It analyzes DNS queries for encoding signals: base64-like entropy in the subdomain, long runs of hex digits, abnormally long labels, long QNAMEs, and suspicious TXT query volume ratios. Responses repeat the name that was asked for, so they are left out. The tools of the OilRig group show why one signal is not enough. [Unit 42](https://unit42.paloaltonetworks.com/dns-tunneling-in-the-wild-overview-of-oilrigs-dns-tunneling/) found hex in some of them and base64 in others. Some put up to 60 characters of data into one query, another only 13.

## Error Handling Strategy

Extractors raise errors, scanners collect them. Each scanner passes the message to `record_error` in `errors.py`, which logs it and appends it to `ScanResult.errors`, and continues with the next file, table, packet, or flow. The CLI checks `result.errors` after the scan completes and exits with code 1 if any errors occurred, but the partial results are still reported.

This "collect and continue" approach means a single corrupt PDF in a directory of 10,000 files does not abort the scan. It also means that the PDF has to show up in the result. A scanner that catches the error and returns no text reports "nothing found" for a file it never read, and nobody goes looking for the difference.

Error messages can leak data as well. Parsers like to quote the value they failed on, so `describe_failure` in `errors.py` only repeats messages written by this project or by the operating system. Of any other exception it reports just the type.

## Performance Considerations

**File scanning** is CPU-bound. Matching the rules takes far longer than reading the files, which are processed one after the other.

**Detection** scales linearly with text length times rule count. With 31 rules and a text chunk of 500 lines, a single detection pass takes about 10 to 40 milliseconds, depending on how much there is to find. It stays linear because no step goes back to the text for every match. `KeywordIndex` finds all keywords once and keeps their positions sorted, so each match looks up its nearest keyword with a binary search. The co-occurrence boost finds the neighbors of a match in the same way.

**Memory** stays bounded through chunking. The plaintext and CSV extractors read 500 lines at a time, and files that expand to far more than their size have a limit (see [Extractors](#extractors)). JSON, YAML, XML, and DOCX files have to be parsed as a whole, which is one reason for `max_file_size_mb`. A line is never split, because the cut could go through a value, so a text file without line breaks is read as a whole as well.

## Key Files Reference

- `cli.py` - Entry point, global options, Typer app
- `engine.py` - Orchestration, connects config to scanners to reporters
- `config.py` - Pydantic models, YAML loading, config search
- `constants.py` - All magic numbers, thresholds, type literals
- `models.py` - Finding, Location, ScanResult, TextChunk
- `compliance.py` - Rule-to-framework mapping, severity classification
- `scoring.py` - Report settings, line numbers, and match-to-finding conversion shared by all scanners
- `redaction.py` - Partial/full/none redaction strategies
- `errors.py` - Extraction errors, failure descriptions that quote no scanned data
- `limits.py` - Limit on what a compressed file may expand to
- `detectors/registry.py` - Rule loading, filtering, scoring pipeline
- `detectors/pattern.py` - Regex matching with allowlist and checksum validation
- `detectors/context.py` - Keyword proximity boost, co-occurrence boost
- `detectors/entropy.py` - Shannon entropy detection, sliding window
- `detectors/rules/` - Rule definitions (pii, financial, credentials, health)
- `extractors/` - Text extraction from 14+ file formats
- `scanners/` - File, database, network scan implementations
- `network/` - PCAP parsing, flow tracking, DPI, DNS exfiltration
- `reporters/` - Console, JSON, SARIF, CSV output
- `commands/` - CLI command implementations (scan, report)

## Next Steps

Now that you understand the architecture:
1. Read [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) for the code walkthrough
2. Try modifying a detection rule in `detectors/rules/pii.py` to see how the scoring pipeline responds
