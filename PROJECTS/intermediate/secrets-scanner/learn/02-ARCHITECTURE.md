# System Architecture

This document breaks down how Portia is designed and why certain architectural decisions were made. We'll trace requests through the system and explain the tradeoffs.

## High Level Architecture

```
┌──────────────────────────────────────────────────────┐
│                       CLI                            │
│           root.go, scan.go, git.go                   │
└───────────────────────┬──────────────────────────────┘
                        │
              ┌─────────┴─────────┐
              ▼                   ▼
      ┌──────────────┐   ┌──────────────┐
      │   Directory   │   │     Git      │
      │    Source     │   │    Source     │
      │ directory.go  │   │   git.go     │
      └──────┬───────┘   └──────┬───────┘
             │                   │
             └─────────┬─────────┘
                       │
                       ▼ chan types.Chunk
              ┌─────────────────┐
              │    Pipeline     │
              │  pipeline.go    │
              ├─────────────────┤
              │                 │
              │  ┌───────────┐  │
              │  │ Worker 1  │  │
              │  │ detector  │  │
              │  └───────────┘  │
              │  ┌───────────┐  │
              │  │ Worker 2  │  │
              │  │ detector  │  │
              │  └───────────┘  │
              │  ┌───────────┐  │
              │  │ Worker N  │  │
              │  │ detector  │  │
              │  └───────────┘  │
              │                 │
              └────────┬────────┘
                       │
                       ▼ chan types.Finding
              ┌─────────────────┐
              │   Collector     │
              │  dedup + merge  │
              └────────┬────────┘
                       │
              ┌────────┴────────┐
              │                 │
              ▼                 ▼
      ┌──────────────┐  ┌──────────────┐
      │  HIBP Check  │  │   Reporter   │
      │  (optional)  │  │  term/json/  │
      │  client.go   │  │    sarif     │
      └──────┬───────┘  └──────────────┘
             │                 ▲
             └─────────────────┘
```

## Component Breakdown

### CLI Layer (`internal/cli/`)

**Purpose:** Parse command line arguments and orchestrate the scan workflow.

**Responsibilities:**
- Route `scan`, `git`, `init`, `pyproject`, `config` commands to their handlers
- Merge CLI flags with TOML config file values (CLI flags take precedence)
- Stop with an error if a setting cannot be used, wherever it comes from: an unknown format, a date that is not in the form `2024-01-31`, a negative depth or size, a misspelled key in the config file, a `--config` file that does not exist. A scan that ignores such a setting looks like one that obeys it
- Create the appropriate Source, run the Pipeline, optionally check HIBP, produce output
- Stop on Ctrl-C. An interrupt cancels the context that the scan and the HIBP lookups watch. The reporters do not watch it, so `executeScan` calls `signal.Reset` before the report. From then on an interrupt ends the process, even if it is stuck writing to a program that does not read
- Keep stdout for the report. The banner, the spinner, the `--verbose` file list, and all warnings go to stderr, so `portia scan --format sarif . > results.sarif` writes a valid file. The spinner only runs when stderr is a terminal

**Interfaces:** Uses Cobra for argument parsing. Each command is a `cobra.Command` with a `RunE` function. The `executeScan` function in `scan.go` is shared between `scan` and `git` commands.

### Config Loader (`internal/config/`)

**Purpose:** Load and merge configuration from `.portia.toml` files.

**Responsibilities:**
- Search for config files in three locations: current directory, `.portia/config.toml`, `~/.config/portia/config.toml`
- Fall back to `pyproject.toml` (`[tool.portia]` table) when no `.portia.toml` is found
- Parse TOML into a `Config` struct with sections for Rules, Scan, Output, HIBP, Allowlist. The struct is filled with the defaults first and the file is decoded over it, so a key that is missing keeps its default
- Reject unknown keys. They are easy to write, because the flag is called `--exclude` and the key `excludes`. In `pyproject.toml` this only concerns the `[tool.portia]` table
- Compile the allowlist into regular expressions, and reject entries that could not take effect
- Provide default templates for `portia init` and `portia pyproject`

**Interfaces:** `Load(path string) (*Config, error)` returns a config or error. Empty path triggers auto-discovery, which returns the defaults if it finds nothing. A path that is given has to exist. `AllowlistConfig.Compile() (types.Allowlist, error)` turns the `[allowlist]` section into what the detector uses.

### Source Interface (`internal/source/`)

**Purpose:** Produce chunks of text from various inputs (directories, git history).

**Responsibilities:**
- Walk filesystem or git object tree
- Skip binary files, paths on `GlobalPathAllowlist`, excluded paths, and oversized files. Both sources ask `isSkipped` in `source.go` about the first three, so they leave out the same files and `--exclude` means the same everywhere
- Split content into 50-line chunks with file path and line number metadata. Both sources use `splitIntoChunks` in `source.go`, so they report the same line for the same file
- Send chunks into a channel for pipeline consumption

**Interfaces:**
```go
type Source interface {
    Chunks(ctx context.Context, out chan<- types.Chunk) error
    TooLarge() int
    String() string
}
```

`TooLarge` counts the files that the last scan left out only because of their size. The CLI prints the number with the advice to raise `--max-size`, so a file that would be skipped at any size, such as a lock file, does not count.

**Directory source** (`directory.go`):
- Uses `filepath.WalkDir` for filesystem traversal
- Skips everything on `GlobalPathAllowlist` without opening it: `.git`, `node_modules`, `vendor`, `.venv`, build output, lock files
- Opens regular files only. A symbolic link in an untrusted repository could point to `~/.aws/credentials`, and opening a named pipe blocks until something writes to it
- Checks file size against configurable max (default 1MB)
- Treats the path it is given differently from the paths below it. That one is scanned even if it is a link or called `vendor`, and it is an error if it is missing or unreadable, because an empty result would look like a clean one. Unreadable paths below it are collected in `Unreadable()` for the CLI to print

**Git source** (`git.go`):
- Uses go-git v5 for in-process git operations
- Opens the repository from any directory inside of it. Linked worktrees, bare repositories, and shallow clones work too
- `scanHistory`: selects commits with the `--branch`, `--since`, and `--depth` filters, then walks them parents first. It sends each version of a file once, together with the commit that added it. A password that sits in a file for 500 commits is one version, not 500 findings
- `scanStaged`: compares the git index with HEAD and sends the files that differ. It never looks at the working tree
- Stops with an error at the first object it cannot read. The Directory source lists an unreadable file and goes on, because one file is all that is missing. A git object that is missing can be a directory with thousands of files in it

### Rule Registry (`internal/rules/`)

**Purpose:** Store detection rules and provide fast keyword-based lookup.

**Responsibilities:**
- Store rules in a map keyed by rule ID
- Provide `MatchKeywords(content)` that returns only rules whose keywords appear in the content
- Support enabling/disabling rules, including the entropy scan, which reports as `EntropyRule`
- Maintain global path and value allowlists, and carry the allowlist from the config file

**Interfaces:** `Register(rule)`, `Get(id)`, `Has(id)`, `All()`, `MatchKeywords(content)`, `Disable(ids...)`, `EnableOnly(ids...)`, `SetAllowlist(allowlist)`, `Len()`

### Detection Engine (`internal/engine/`)

**Purpose:** Apply rules to chunks and produce findings.

**Detector** (`detector.go`):
- Takes a chunk, runs keyword pre-filter via registry
- For each matched rule, scans line by line with regex
- Extracts secret from capture group
- Validates entropy if the rule has an entropy threshold
- Runs through FilterFinding for false positive reduction, then through the allowlist from the config file
- Scans the same lines once more for random-looking strings that no rule caught, unless `high-entropy-string` is disabled

**Filter** (`filter.go`):
- `IsPlaceholder` - checks against GlobalValueAllowlist patterns, and for descriptions in brackets such as `<your token>`
- `IsTemplated` - checks for `${...}`, `{{...}}`, `os.getenv()`, `process.env.`
- `IsReference` - checks for paths, URLs, and dotted names that end in the name of a secret, such as `settings.db.password`
- `IsStopword` - splits secret on `_-./` delimiters, checks parts against 700+ stopwords
- `IsAllowedPath` - checks file path against GlobalPathAllowlist
- `FilterFinding` - orchestrates all checks, returns true if finding is real. Skips `IsReference` and `IsStopword` for rules that match a fixed format

**Pipeline** (`pipeline.go`):
- Creates errgroup with source goroutine + N worker goroutines + collector goroutine
- Workers pull chunks from channel, run detector, push findings to findings channel
- Collector merges all findings. When it is done, they are sorted by commit, file, and line, and deduplicated by ruleID+filePath+secret, so the first occurrence of a secret in a file is the one that stays

### HIBP Client (`internal/hibp/`)

**Purpose:** Check detected secrets against the Have I Been Pwned breach database.

**Responsibilities:**
- SHA-1 hash computation
- k-anonymity API queries (5-char prefix)
- LRU cache (10,000 entries) for repeated lookups of the same secret
- Circuit breaker (5 failed lookups in a row = 60s cooldown)

**Interfaces:** `Check(ctx, secret) (Result, error)`

### Reporters (`internal/reporter/`)

**Purpose:** Format scan results for output.

**Terminal** (`terminal.go`): Colored output with severity-based colors (red for CRITICAL, yellow for MEDIUM), secret masking (never more than half of a secret is shown), SHA truncation for git commits, HIBP breach status. The source line it prints for context has every secret of the scan masked, since a line can hold more than one. File names, source lines, and authors go through `ui.Printable`, which writes control characters out as text. A repository you scan is not one you trust, and an escape sequence in a comment could otherwise erase the finding from your screen. The CLI does the same with errors about the config file, since those quote what is in it.

**JSON** (`json.go`): Structured JSON with `findings` array and `summary` object. Secrets are masked in output.

**SARIF** (`sarif.go`): SARIF v2.1.0 compliant output with tool metadata, rule definitions, results with locations and properties. File paths are written as URIs.

**Interfaces:** `Reporter` interface with `Report(w io.Writer, result *types.ScanResult) error`. Factory function `New(format) (Reporter, error)` returns the appropriate implementation, or an error for a format it does not know.

## Data Flow

### Tracing: `portia scan ./myproject`

Step-by-step walkthrough of what happens when you run a directory scan:

```
1. CLI parses arguments
   Cobra finds the scan command and fills the flag variables

2. Config loading
   root.go:initConfig() → config.Load(cfgFile)
   Runs as PreRunE of scan, git, and config show, the commands that use a config
   Gives each flag that is not on the command line the value from the config
   Format defaults to "terminal", maxSize defaults to 1MB
   scan.go:runScan() then receives path="./myproject"

3. Registry setup
   scan.go:newRegistry() → rules.NewRegistry() + rules.RegisterBuiltins(reg)
   Loads 150 rules into the registry map
   Applies the rule selection from config: reg.EnableOnly(...), reg.Disable(...)
   Compiles and sets the allowlist from config: reg.SetAllowlist(...)
   Stops here if the config names an unknown rule or an invalid pattern

4. Source creation
   scan.go:runScan() → source.NewDirectory(path, maxSize, excludes)
   Creates Directory struct with path, max file size, exclude patterns

5. Pipeline execution
   scan.go:executeScan() → reporter.New(format)
   Stops here if the format is unknown, before time is spent on a scan
   Then engine.NewPipeline(reg).Run(ctx, src)

   5a. Source goroutine starts
       Calls src.Chunks(ctx, chunks)
       Fails if ./myproject does not exist or cannot be read
       WalkDir traverses ./myproject
       Skips .git, node_modules, vendor, lock files, binary extensions, links
       Splits each file into 50-line chunks
       Sends each chunk into the chunks channel

   5b. Worker goroutines start (2-16 based on NumCPU)
       Each pulls chunks from the channel
       Calls detector.Detect(chunk):
         - reg.MatchKeywords(chunk.Content) → only rules with matching keywords
         - For each matched rule, scan each line with rule.Pattern regex
         - Extract secret from capture group
         - If rule has entropy threshold, compute Shannon entropy and compare
         - Run FilterFinding: IsPlaceholder → IsTemplated → IsReference →
           IsStopword → path allowlist, then the allowlist from config
         - Entropy scan for random-looking strings no rule caught
         - If all checks pass, create Finding and send to findings channel

   5c. Collector goroutine
       Pulls findings from findings channel
       Appends to allFindings slice (mutex-protected)

   5d. Wait for all goroutines (errgroup.Wait)
       Sort findings by commit, file, line, and rule
       Dedup findings by ruleID+filePath+secret

6. HIBP verification (if --hibp flag)
   scan.go:checkHIBP(ctx, result)
   For each password finding, calls client.Check(ctx, finding.Secret)
   Updates finding.HIBPStatus and finding.BreachCount
   Counts failed lookups in result.HIBPFailed, apart from HIBPChecked

7. Reporter output
   scan.go:executeScan() → signal.Reset(), then rep.Report(os.Stdout, result)
   Terminal: colored table with severity, rule, file:line, masked secret
   JSON: structured JSON to stdout
   SARIF: SARIF v2.1.0 JSON to stdout
```

## Concurrency Model

The pipeline uses Go's errgroup pattern for structured concurrency:

```
                    errgroup
                   ┌────────────────────────────────┐
                   │                                │
  Source goroutine │  ──chunks──▶  Worker 1          │
                   │              Worker 2          │
                   │              ...               │
                   │              Worker N          │
                   │              ──findings──▶     │
                   │                    Collector   │
                   │                                │
                   └────────────────────────────────┘
```

**Why bounded workers?** CPU-bound regex matching doesn't benefit from unbounded parallelism. Too many goroutines competing for CPU time causes context switching overhead. The formula `min(max(NumCPU, 2), 16)` gives 2 workers on single-core machines and caps at 16 on large servers.

**Why errgroup?** It provides two things: (1) if any goroutine returns an error, the context is cancelled and all goroutines wind down cleanly, and (2) `g.Wait()` blocks until all goroutines complete, giving you a single point to check for errors.

**Channel sizing:** Channels are buffered at `workers * 4`. This allows the source to stay ahead of workers (avoiding blocking on sends) without unbounded memory growth. If workers are slow, the source will block once the buffer fills, providing natural backpressure.

**The detectWg dance:** Workers share a separate `sync.WaitGroup` so we know when all detection is done. The collector goroutine runs in the same errgroup but only closes after all workers finish. This prevents the collector from exiting early while findings are still being produced. See `Run` in `pipeline.go`.

**Why the results are sorted:** Workers finish in a different order on every run, so findings arrive shuffled. Without the sort in `dedup`, a password on lines 10 and 510 would be reported at line 10 in one scan and at line 510 in the next, depending on which worker was faster, and comparing two reports would show differences that are not there. Whatever depends on goroutine timing or on the order of a Go map has to be put in order before a user sees it.

## Configuration Resolution

Configuration is resolved in this order (later overrides earlier):

```
1. Defaults (hardcoded)
   Format: "terminal"
   MaxSize: 1MB (1 << 20)
   Workers: min(max(NumCPU, 2), 16)
   HIBP: disabled
   Verbose: false
   NoColor: false

2. Config file (.portia.toml)
   Searched in order:
     .portia.toml (current directory)
     .portia/config.toml
     ~/.config/portia/config.toml
   First found is loaded. Later paths are not checked.
   If none found, falls back to pyproject.toml ([tool.portia] table).

3. CLI flags
   --format, --verbose, --no-color, --exclude, --max-size, --hibp
   For the git command also --since and --depth
   These always win over config file values.
   --config names the file for step 2 instead of the search.
```

`init`, `pyproject`, and `config rules` read no config, so they work next to a file that does not parse. That matters for `init`: the `.portia.toml` it writes takes the place of a `pyproject.toml` that is only a template.

This merge logic is in `initConfig` in `internal/cli/root.go`, and in `runGit` in `git.go` for the two git flags. Both use `unlessSet`, which asks Cobra whether the flag was on the command line and takes the config value only if it was not. It is tempting to check for a zero value instead, as in `if depth == 0 { depth = cfg.Scan.Depth }`. That is wrong for every flag whose zero value means something: `--depth 0` and `--hibp=false` could never override the config file.

## Rule Matching Strategy

The detection pipeline is optimized for speed. Regex matching is expensive, so the goal is to avoid running regex against content that will never match.

```
Content chunk (50 lines of code)
        │
        ▼
┌───────────────────┐
│  Keyword Filter   │  ← O(rules * keywords) string.Contains
│  ~95% eliminated  │
└────────┬──────────┘
         │ Only rules whose keywords appear in this chunk
         ▼
┌───────────────────┐
│  Line-by-Line     │  ← O(lines * matched_rules) regex
│  Regex Matching   │
└────────┬──────────┘
         │ Raw matches with capture groups
         ▼
┌───────────────────┐
│  Secret Extract   │  ← Extract from capture group
│  + Entropy Check  │     Discard if below threshold
└────────┬──────────┘
         │ Validated candidates
         ▼
┌───────────────────┐
│  Filter Chain     │  ← IsPlaceholder → IsTemplated → IsReference
│                   │     → IsStopword → Allowlists
└────────┬──────────┘
         │ Real findings only
         ▼
      Finding
```

The keyword filter is the key performance optimization. If a 50-line chunk of HTML doesn't contain any strings like `password`, `secret`, `key`, `token`, `AKIA`, `ghp_`, `sk_live`, etc., then zero rules will match and zero regex patterns need to run against it. In practice, this eliminates the vast majority of chunks.
