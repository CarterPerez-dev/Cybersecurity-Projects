# 02-ARCHITECTURE.md

# Architecture

This document covers the system design of credenum: how components connect, why they're structured this way, and the trade-offs behind the design decisions.

## High-Level Architecture

```
┌──────────────────────────────────────────────────────────────────────────┐
│                          CLI (harvester.nim)                             │
│  Parse arguments → Validate config → Route to dry-run or scan           │
└──────────────────────────────────┬───────────────────────────────────────┘
                                   │ HarvestConfig
                                   ▼
┌──────────────────────────────────────────────────────────────────────────┐
│                         Runner (runner.nim)                              │
│  Iterate enabled modules → Dispatch to collectors → Aggregate results   │
└───────┬──────────┬──────────┬──────────┬──────────┬──────────┬──────────┘
        │          │          │          │          │          │
        ▼          ▼          ▼          ▼          ▼          ▼
  ┌──────────┐┌─────────┐┌───────┐┌─────────┐┌─────────┐┌──────────┐
  │ browser  ││  ssh    ││ cloud ││ history ││ keyring ││   git    │
  └──────────┘└─────────┘└───────┘└─────────┘└─────────┘└──────────┘
        │          │          │          │          │          │
        └──────────┴──────────┴──────────┴──────────┴──────────┘
                                   │
                            ┌──────┴──────┐
                            │  apptoken   │
                            └─────────────┘
                                   │
                    All collectors share base.nim utilities
                    All return CollectorResult
                                   │
                                   ▼
┌──────────────────────────────────────────────────────────────────────────┐
│                         Report Assembly                                  │
│  Combine CollectorResults → Calculate severity summary → Add metadata   │
└──────────────────────────────┬───────────────────────────────────────────┘
                               │ Report
                    ┌──────────┴──────────┐
                    ▼                     ▼
          ┌─────────────────┐   ┌─────────────────┐
          │ terminal.nim    │   │ json.nim         │
          │ Box-drawn color │   │ Structured JSON  │
          │ text for stdout │   │ for stdout/file  │
          └─────────────────┘   └─────────────────┘
                    │                     │
                    └──────────┬──────────┘
                               ▼
                        Exit code 0/1/2
     (0=clean, 1=high/critical findings, 2=scan or report incomplete)
```

## Component Breakdown

### CLI Layer (harvester.nim)

**Purpose:** Parse command-line arguments, build configuration, and orchestrate the scan lifecycle.

**Responsibilities:**
- Parse CLI flags using Nim's `parseopt` (no external dependencies)
- Construct a `HarvestConfig` with validated settings, and stop on an unknown flag, module or format, a missing value, or a target that cannot be entered
- Short-circuit for `--help`, `--version`, and `--dry-run`
- Call the runner, print the rendered output, and determine exit code

**Interfaces:**
- Input: Raw command-line arguments
- Output: Exit code (0, 1 or 2), rendered output to stdout, problems with the run itself to stderr

The CLI layer is deliberately thin. It does no scanning and no output formatting. It builds config, calls the runner, picks the formatter, and exits.

Strict parsing matters more here than in most tools. A typo such as `--modules shh` that is silently ignored would scan nothing and print a clean report, and a CI job would trust it.

### Runner (runner.nim)

**Purpose:** Map enabled module categories to their collector implementations and aggregate results.

**Responsibilities:**
- Maintain the `Category → CollectorProc` routing table via `getCollector`
- Iterate through `config.enabledModules` and invoke each collector
- Contain a crash in one collector, so that the others still report (`runCollector`)
- Add the paths each module looks at, which `--verbose` shows
- Time the full scan duration
- Sum severity counts into the report summary

**Interfaces:**
- Input: `HarvestConfig`
- Output: `Report` (metadata + results + summary)

The runner doesn't know how collectors work internally. It gets a function pointer from `getCollector`, calls it, and collects the result. For a new collector, the only change here is a case in the routing table and an import (see [Adding a New Collector](#adding-a-new-collector) for the rest).

### Collectors (collectors/*.nim)

**Purpose:** Each collector scans for one category of credential exposure and returns findings.

**Responsibilities:**
- Scan known file paths for the category
- Analyze file contents and permissions
- Construct `Finding` objects with severity classification
- Return a `CollectorResult` with all findings and any errors

**Shared interface:** Every collector exports a `collect` proc with the signature:

```nim
proc collect*(config: HarvestConfig): CollectorResult {.nimcall, raises: [].}
```

This uniform signature is what makes the routing table work. The runner doesn't need to know which collector it's calling.

### Base Utilities (collectors/base.nim)

**Purpose:** Provide shared file system operations and finding construction helpers.

**Responsibilities:**
- One gate to the scanned files: existence checks, directory listing, and reading text or JSON
- Exclude patterns, applied inside that gate
- POSIX stat-based permission inspection, including the parent directories
- File metadata extraction (size, modification time, permissions string)
- Finding and credential factory functions
- Permission-based severity calculation
- Searching configuration files for a key with a real value
- Value redaction for credential previews

All collectors go through `safeFileExists`, `safeDirExists`, `walkEntries`, `readFileContent` and `readJson` rather than using `os` and `posix` directly. Each of them takes the config and the collector's result. That is what makes three rules hold for every path, without each collector having to remember them:

1. An excluded path is not opened, listed or reported.
2. A path that exists but cannot be opened is added to `errors`. A missing file is not an error.
3. Only regular files are read, and only up to a limit. A FIFO, a device or an oversized file cannot stall or exhaust the scan.

The scanned home belongs to someone else. During an incident it may belong to an attacker, so the scanner treats every name, type and size in it as untrusted input. The content is untrusted too. A small file must not cause a large report or a long search, so a Firefox profile is checked once however often `profiles.ini` names it, a repeated SSH setting is one finding with a number, and the time for a history line grows with its length and no faster.

### Output Renderers (output/*.nim)

**Purpose:** Transform a `Report` into human-readable or machine-readable output.

**terminal.nim:**
- Renders the ASCII banner, module headers with box drawing, severity badges with ANSI colors, finding details, and a summary footer
- Handles visual-length calculation for strings containing ANSI escape codes and multi-byte UTF-8 characters
- Respects `--quiet` (suppress banner) and `--verbose` (show empty modules and the scanned paths)

**json.nim:**
- Converts the entire `Report` to a nested JSON structure
- Provides the document for stdout with `--format json` or `both`, and for the file given with `--output`, whatever the format
- Creates that file with mode `0600`, because the report is a list of where the credentials are
- Uses Nim's stdlib `json` module for serialization

**text.nim:**
- Spells out control characters in scanned text, so that a file name cannot clear the screen or forge a line of the report
- Spells out bytes that are not valid UTF-8 as `\xNN`, so that a file name with a stray byte cannot make the JSON report unreadable
- Writes finished text, and says when it could not be written completely, for example to a full disk

`renderTerminal` and `renderJson` turn a `Report` into a string and do nothing else. `main` prints that string, so there is one place that has to notice a failed write to stdout. `saveJson` does the same for the report file.

## Data Flow

### Primary Flow: Full Scan

1. User runs `credenum --modules ssh,cloud --format terminal`
2. `parseCli()` parses arguments into `HarvestConfig` with `enabledModules = @[catSsh, catCloud]`
3. `main()` checks that the target can be entered and calls `runCollectors(config)`
4. Runner iterates `[catSsh, catCloud]`:
   - Looks up `ssh.collect` via `getCollector(catSsh)`, calls it through `runCollector`
   - `ssh.collect` calls `scanKeys`, `scanConfig`, `scanAuthorizedKeys`, `scanKnownHosts`
   - Each sub-scanner uses `base.nim` to check files, read contents, analyze permissions
   - Returns `CollectorResult` with findings and timing
   - Same for `cloud.collect` → `scanAws`, `scanGcp`, `scanAzure`, `scanKubernetes`
5. Runner sums severity counts into `Report.summary`
6. `main()` adds UTC timestamp to metadata and saves the report if `--output` is given
7. `renderTerminal(report, quiet, verbose)` builds the formatted output, and `print` writes it
8. `exitCode(report)` returns 1 if any CRITICAL or HIGH findings exist, otherwise 2 if any module has errors, otherwise 0

### Secondary Flow: Dry Run

1. User runs `credenum --dry-run`
2. `parseCli()` sets `config.dryRun = true`
3. `main()` prints `renderDryRun(config)`: the target directory and, for each enabled module, the paths it would look at. They come from `ModuleTargets` in config.nim, without the ones that `--exclude` covers. No report is created, so `--format` and `--output` have no effect
4. Exit with code 0 (no scanning occurs)

### Finding Construction Flow

When a collector discovers a credential file:

```
Excluded or missing?  yes → nothing to report
    │
    ▼ no
Can it be opened? is it a regular file? is it small enough?  no → errors
    │
    ▼ yes (readFileContent or readJson returns the content)
Analyze content (is it a private key? does it contain tokens?)
    │                          │
    ▼ holds a credential       ▼ does not
escalate(severity, path)      usually INFO, whatever the file mode
(isWorldReadable, isGroupReadable)
    │                          │
    └────────────┬─────────────┘
                 ▼
Build Finding:
  ├── makeFinding(path, desc, category, severity)        [no credential detail]
  └── makeFindingWithCred(path, desc, category, sev, cred)  [with credential detail]
        │
        ▼
  Finding includes:
    path, category, severity, description,
    permissions (from getPermsString),
    modified (from getModifiedTime),
    size (from getFileSizeBytes),
    credential (optional: source, type, preview, metadata)
```

## Type System Design

### Core Types (types.nim)

```
                        ┌───────────────┐
                        │    Report     │
                        ├───────────────┤
                        │ metadata      │──── ReportMetadata
                        │ results       │──── seq[CollectorResult]
                        │ summary       │──── array[Severity, int]
                        └───────────────┘
                               │
                    ┌──────────┴──────────┐
                    ▼                     ▼
          ┌─────────────────┐   ┌─────────────────┐
          │ ReportMetadata  │   │ CollectorResult  │
          ├─────────────────┤   ├─────────────────┤
          │ timestamp       │   │ name             │
          │ target          │   │ category         │
          │ version         │   │ targets          │
          │ durationMs      │   │ findings         │──── seq[Finding]
          │ modules         │   │ durationMs       │
          └─────────────────┘   │ errors           │
                                └─────────────────┘
                                        │
                                        ▼
                              ┌─────────────────┐
                              │    Finding       │
                              ├─────────────────┤
                              │ path            │
                              │ category        │──── Category enum
                              │ severity        │──── Severity enum
                              │ description     │
                              │ credential      │──── Option[Credential]
                              │ permissions     │
                              │ modified        │
                              │ size            │
                              └─────────────────┘
                                        │
                              ┌─────────┴────────┐
                              ▼                  ▼
                    ┌──────────────┐    ┌──────────────┐
                    │  Severity    │    │  Credential   │
                    ├──────────────┤    ├──────────────┤
                    │ svInfo       │    │ source       │
                    │ svLow        │    │ credType     │
                    │ svMedium     │    │ preview      │
                    │ svHigh       │    │ metadata     │
                    │ svCritical   │    └──────────────┘
                    └──────────────┘
```

### Why This Structure

**Severity as an enum with string values:** Each severity level maps directly to a display label (`"info"`, `"low"`, `"medium"`, `"high"`, `"critical"`). Using an enum rather than strings means severity comparisons are integer operations, severity can be used as an array index (for colors, labels, and summary counts), and invalid severity values are caught at compile time.

**Finding with Optional Credential:** Not every finding has credential details. An SSH directory with wrong permissions is a finding but doesn't have a credential to display. A `.pgpass` file has specific entries worth showing. The `Option[Credential]` type makes this explicit rather than using an empty Credential struct.

**Credential with metadata Table:** Different credential types have different attributes. An AWS credential has profile count, static/session key counts. An SSH key has encryption status. A Kubernetes config has context and user counts. A `Table[string, string]` metadata field handles this variation without needing a different Credential type per category.

**CollectorResult with errors seq:** Filesystem operations can fail (permission denied, a file above the size limit, JSON that doesn't parse). Rather than aborting, collectors add the path and the reason to the errors list and continue. The output renderer shows these errors alongside findings so the user knows what couldn't be scanned, and they turn a scan that would otherwise exit with 0 into a 2.

**Report.summary as array[Severity, int]:** Using the Severity enum as an array index gives O(1) lookup for severity counts and makes iteration natural: `for sev in Severity: report.summary[sev]`.

### Configuration Types

```nim
HarvestConfig = object
  targetDir: string           # Which home directory to scan
  enabledModules: seq[Category]  # Which collectors to run
  excludePatterns: seq[string]   # Paths/names to skip
  outputFormat: OutputFormat     # terminal, json, or both
  outputPath: string           # File path for JSON output
  dryRun: bool                 # Preview mode
  quiet: bool                  # Suppress banner
  verbose: bool                # Show empty modules and scanned paths
```

The config object is passed to every collector by value. Collectors never modify it.

```nim
CollectorProc = proc(config: HarvestConfig): CollectorResult {.nimcall, raises: [].}
```

The `CollectorProc` type alias defines the contract every collector must satisfy. The `raises: []` pragma means the proc cannot let a catchable exception escape. This is enforced at compile time by `{.push raises: [].}` at the top of every file. Defects, such as an index out of bounds, are not covered (see [Error Handling Strategy](#error-handling-strategy)).

## Design Patterns

### Strategy Pattern (Collector Dispatch)

The runner uses the strategy pattern for collector dispatch. Each Category maps to a collector function with an identical signature:

```
getCollector(catBrowser) → browser.collect
getCollector(catSsh)     → ssh.collect
getCollector(catCloud)   → cloud.collect
...
```

This is a case statement rather than a table because Nim's exhaustive case checking ensures every Category has a handler. If you add a new Category to the enum, the compiler forces you to handle it in `getCollector`.

### Factory Pattern (Finding Construction)

The `makeFinding` and `makeFindingWithCred` functions in base.nim are factories that handle the boilerplate of constructing a Finding: looking up permissions, modification time, and file size. Collectors call the factory with just the path, description, category, and severity. This prevents inconsistencies where one collector forgets to set the modification time or uses a different permissions format.

### Layered Scanning (Within Collectors)

Each collector internally uses a layered scanning approach where sub-scanners handle specific aspects:

```
ssh.collect
  ├── scanKeys         # Private key files
  ├── scanConfig       # SSH client configuration
  ├── scanAuthorizedKeys   # Authorized public keys
  └── scanKnownHosts      # Known host entries
```

Sub-scanners modify the `CollectorResult` in-place via `var` parameter rather than returning separate results. This avoids allocation overhead from merging multiple sequences.

## Severity Classification Model

The severity model has two inputs: content analysis and permission analysis. Content decides first, and only a file that holds a credential is then raised by its permissions.

```
Content-based severity:
  ┌─────────────────────────────────────────────────┐
  │ Unencrypted SSH key           → HIGH            │
  │ Encrypted SSH key or Rclone   → INFO            │
  │   configuration                                 │
  │ Plaintext Git credentials     → HIGH            │
  │ AWS static keys (AKIA)        → HIGH            │
  │ GCP service account key       → HIGH            │
  │ Kubernetes token, key or      → HIGH            │
  │   password                                      │
  │ Database password file        → HIGH            │
  │ Secret in shell history       → HIGH            │
  │ Credential on a command line  → MEDIUM          │
  │ Config file (no secrets)      → INFO            │
  └─────────────────────────────────────────────────┘

Permission-based override for files with a credential (escalate):
  ┌─────────────────────────────────────────────────┐
  │ Everyone can read it          → CRITICAL        │
  │ Its group can read it         → at least HIGH   │
  │ Only the owner can read it    → (no override)   │
  └─────────────────────────────────────────────────┘

Directories such as ~/.ssh (directorySeverity):
  ┌─────────────────────────────────────────────────┐
  │ Everyone or its group can     → MEDIUM          │
  │   list it                                       │
  │ Looser than 0700              → LOW             │
  │ Owner-only                    → INFO            │
  └─────────────────────────────────────────────────┘
```

An encrypted SSH key (INFO from content) that everyone can read becomes CRITICAL. A `known_hosts` file or an AWS config without keys stays INFO, although both are normally `0644`.

A directory is never worse than MEDIUM, because listing it reveals names, not content. The files inside are graded on their own. For `~/.ssh` that happens anyway. For the data directories of desktop applications (Slack, Discord, VS Code, Bitwarden), `addAppFindings` checks the few files that hold a session or a vault, and adds a finding for each one that other users can read. Without that step, a world-readable vault would hide behind a MEDIUM directory.

"Can read it" takes more than the read bit of the file. `isWorldReadable` and `isGroupReadable` in base.nim resolve symlinks and then require search permission on every parent directory. A `0644` file in a `0700` home is not exposed, and a key linked from a shared directory is judged by where it really is.

## Configuration Architecture

### Zero External Configuration

The tool has no configuration files, no environment variables, and no dotfiles. All configuration comes from CLI flags with sensible defaults:

| Setting | Default | Override |
|---------|---------|----------|
| Target directory | Current user's home | `--target <path>` |
| Enabled modules | All 7 | `--modules ssh,git,...` |
| Exclude patterns | None | `--exclude .cache,vendor` |
| Output format | Terminal | `--format json\|both` |
| Output file | None (stdout only) | `--output report.json` |

Each of these also has a short form (`-t`, `-m`, `-e`, `-f`, `-o`), and `credenum --help` lists them.

An exclude entry without a leading slash matches whole path components below the target: `vendor` skips every directory or file of that name, `.aws/credentials` skips that file. An entry with a leading slash is an absolute path and covers everything under it. Both may be written with dots and doubled slashes, so `./projects/legacy` means `projects/legacy`. Excludes apply to every collector. The path of the target itself is never matched, so `--target /srv/legacy/bob --exclude legacy` still scans bob's home.

This is intentional. A security tool that reads config from the filesystem creates a circular dependency: you're scanning for exposed configuration while relying on configuration that could itself be tampered with.

### Constants Architecture

All scan targets, patterns, and thresholds are defined as compile-time constants in `config.nim`. This means:

- No runtime configuration parsing
- No allocation for path lists or pattern arrays
- Compiler can inline and optimize all constant lookups
- Adding a history file, a browser directory or a token prefix is a one-line change to a constant array

`ModuleTargets` is built from the path constants and lists what each module looks at. `--dry-run` and `--verbose` print it. A second list could drift away from what the collectors really do, so the "listed scan paths" suite in `tests/test_scan.nim` checks both directions: every finding lies at a listed path, and every listed path is looked at.

The constants are organized by category (SSH, AWS, GCP, browser, etc.) with clear groupings. UI constants (colors, box-drawing characters, severity labels) are also in config.nim to keep them centralized.

## Error Handling Strategy

### No Uncaught Exceptions

Every file in the project starts with `{.push raises: [].}`. This Nim pragma tells the compiler that no proc in this file is allowed to let a catchable exception escape. Any call to a function that might raise (file I/O, string operations, etc.) must be wrapped in try/except.

This is enforced at compile time. If you add a call to `readFile()` without a try/except, the compiler will reject it with an error showing exactly which function could raise and where.

The pragma does not cover Defects. An index out of bounds or a failed range check is a bug, not an expected error, and Nim leaves it out of the check. Since a scanned file could trigger such a bug on purpose, `runCollector` in runner.nim catches Defects per module: the module reports that it stopped, and the other modules still deliver their findings.

### Error Recovery Pattern

Every access to a scanned file follows the same pattern:

1. Try the operation
2. On success, process the result
3. On failure, add the path and the system's reason to the error list, and return nothing

```
safeFileExists()  → false, and an error unless the file is just missing
readFileContent() → none(string), and an error if the file exists
readJson()        → nil, and an error if the file exists
walkEntries()     → no entries, and an error
getNumericPerms() → -1
```

Returning `none(string)` instead of `""` is the important part. An empty string would let a collector report "0 static keys" about a file it could not open.

Collectors never abort. A failed directory walk adds an error message and continues scanning other paths. The final report shows both findings and errors, so the user knows what was scanned and what was skipped.

### Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Every path was checked, no HIGH or CRITICAL findings |
| 1 | HIGH or CRITICAL findings detected |
| 2 | Incomplete: a wrong argument, a target that cannot be entered, a path that could not be checked while nothing HIGH was found, or a report that could not be written |

The exit code is determined after all output is rendered. This allows the tool to be used in scripts and CI pipelines:

```bash
credenum --quiet --format json -o report.json > /dev/null
case $? in
  0) echo "clean" ;;
  1) echo "findings detected" ;;
  *) echo "scan incomplete" ;;
esac
```

If a directory belongs to another user, for example the data volume of a database container, and you accept that it is not checked, exclude it. An excluded path is not an error.

## Performance Considerations

### Sequential Collector Execution

Collectors run sequentially, not in parallel. This is a deliberate choice:

- Most collectors complete in under 10ms (the target is a single home directory, not a network scan)
- Sequential execution produces deterministic output ordering
- No thread synchronization overhead
- Total scan time is typically under 100ms for a full home directory

If parallel execution were needed (e.g., for network shares or very large home directories), the uniform `CollectorProc` signature makes parallelization straightforward: spawn each collector in a thread and collect results.

### Memory Efficiency

- All constant data (paths, patterns, colors) is compiled into the binary, not allocated at runtime
- File contents are read entirely into strings (not streamed) because credential files are small (typically under 1KB), but never more than a limit: 1 MiB for JSON and Firefox's `profiles.ini`, 64 MiB for shell history, 8 MiB for everything else. A larger file is listed under errors
- JSON has a low limit because a parsed tree is much larger than its text. 4 MiB of `{},{},...` takes more than 500 MB. `profiles.ini` has one because every path in it that cannot be opened becomes an error of its own
- Private keys are recognized by the first 64 KiB of a file, so a core dump in `~/.ssh` costs nothing
- Shell history scanning looks at the newest 50,000 lines and at the first 64 KiB of each. This limits the work, not the memory, because the file is read first
- Recursive directory walking (for SSH keys, .env files, .kdbx databases and the entries of a password store) is depth-limited to 5 levels
- Findings are collected into sequences that grow as needed, with no pre-allocation

### Binary Size

| Build | Size | Notes |
|-------|------|-------|
| Debug (`just build`) | ~1.1MB | Symbols and stack traces, needs the system's C library |
| Release (`just release`) | ~300KB | Optimized, LTO, stripped, needs the system's C library |
| Static release (`just release-static`) | ~330KB | musl, no dependencies |
| Static release without `musl-gcc` | ~1.1MB | glibc linked in, no dependencies |
| Compressed (`just release-small`) | ~150KB | UPX on top of the static release with musl |

Measured on x86_64 with Nim 2.2.6 and gcc 14. The compressed binary is small enough to transfer over slow connections or embed in other tools.

## Extensibility

### Adding a New Collector

To add a new collector (e.g., for container credentials):

1. Add a new value to the `Category` enum in `types.nim`
2. Add the module name, its description and the paths it looks at to `ModuleNames`, `ModuleDescriptions` and `ModuleTargets` in `config.nim`
3. Create `collectors/container.nim` implementing `proc collect*(config: HarvestConfig): CollectorResult`
4. Add the import and case branch in `runner.nim`'s `getCollector`

The compiler will guide you. The three arrays are indexed by `Category`, so after step 1 it rejects each of them until the new entry is there, and then the case statement in `getCollector`. Nothing else is needed for the module to run by default: `AllModules` and the list in `--help` are derived from the enum and `ModuleNames`.

### Adding a New Output Format

To add a new output format (e.g., SARIF):

1. Add a value to the `OutputFormat` enum
2. Create `output/sarif.nim` with a `proc renderSarif*(report: Report): string` that returns the document, like `renderJson`
3. Add the format name in `harvester.nim`'s `parseCli` and the case branch in `main`, which prints it

The output module receives the complete `Report` and has full freedom in how it renders it.

### Adding New Scan Targets

To scan for a new credential file within an existing category:

1. Add the path constant to `config.nim`, and to `ModuleTargets` unless it is inside a directory or array that is listed there already
2. Add scanning logic in the relevant collector. For a configuration file that holds a credential only sometimes, an entry in `ConfigTargets` in `apptoken.nim` is enough
3. Add the file with and without a credential to the collector's suite in `tests/`
4. Plant the file in `tests/docker/plant.sh` and add a check for it to `validate.sh`

No other files need to change.

## Limitations

**Linux-only.** The tool targets Linux credential storage paths. macOS stores credentials differently (Keychain, different browser paths). Windows has an entirely different model (Credential Manager, DPAPI). Supporting other platforms would require platform-specific collector implementations.

**Read-only.** The tool detects but doesn't remediate. It won't fix permissions, encrypt keys, or rotate credentials. This is intentional: a scanning tool should never modify the filesystem it's inspecting.

**Static paths.** Credential paths are compiled into the binary as constants. Non-standard installations (e.g., Firefox installed via Flatpak, Snap-based browsers, custom HOME directory layouts) may store credentials in different locations that the tool doesn't check.

**No credential decryption.** The tool identifies encrypted credential stores but doesn't attempt to decrypt them. It checks whether encryption is present and whether file permissions expose the encrypted data, but it doesn't evaluate encryption strength or attempt brute-force.

**Read access by mode bits only.** Exposure is judged by the file mode and the parent directories. Access granted through ACLs is not evaluated. Neither is write access. Whoever can write to `~/.ssh` can replace the files in it, but a `0777` directory gets the same MEDIUM as a `0755` one.

**The number of findings is not limited.** Every `.env` file, private key and password database is a finding of its own, so the report grows with the number of such files. 100,000 of them take about 150 MB of memory for the terminal report and 400 MB for JSON.

**Linked directories are not followed.** Recursive searches follow symlinks to files but not to directories, so that a link cannot send the scan in circles or out of the home. A key behind `~/.ssh/work -> ~/dotfiles/ssh` is not found, unless `~/.ssh` itself is the link.

## Key Files Reference

| File | Purpose |
|------|---------|
| `src/harvester.nim` | Entry point, CLI parsing, main loop |
| `src/runner.nim` | Collector dispatch and result aggregation |
| `src/types.nim` | All type definitions |
| `src/config.nim` | All constants (paths, patterns, colors, UI) |
| `src/collectors/base.nim` | Shared utilities for all collectors |
| `src/collectors/commands.nim` | Finds credentials in recorded command lines, used by history.nim |
| `src/collectors/*.nim` | One file per credential category |
| `src/output/terminal.nim` | Terminal renderer with box drawing |
| `src/output/json.nim` | JSON serializer and report file |
| `src/output/text.nim` | Makes text from scanned files safe to print, writes finished text |
| `tests/test_all.nim` | Unit tests, imports the suites below |
| `tests/homes.nim` | Builds throwaway homes for the suites |
| `tests/test_*.nim` | Suites for the collectors, the command line, `install.sh` and the integration scripts |
| `tests/docker/` | Docker integration test: image, planted homes, checks |
| `scripts/zigcc` | Zig's C compiler as one command, for the cross-compile recipes |
| `config.nims` | Nim compiler configuration |
| `Justfile` | Build automation commands |

## Next Steps

- Read [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) to see how each component is implemented, with code walkthroughs of the CLI parser, collector modules, permission analysis, and output rendering
- Read [04-CHALLENGES.md](./04-CHALLENGES.md) for extension ideas
