# System Architecture

This document breaks down how sentinel is designed and why certain architectural decisions were made.

## High Level Architecture

```
┌────────────────────────────────────────────────────────────┐
│                     CLI Layer (cobra)                       │
│  cmd/sentinel/main.go → internal/cli/root.go               │
│  Subcommands: scan, baseline save, baseline diff            │
│  Flags: --json, --min-severity, --root, --ignore-file       │
└──────────────────────────┬─────────────────────────────────┘
                           │
              ┌────────────┼────────────────┐
              ▼            ▼                ▼
┌──────────────────┐ ┌───────────┐ ┌──────────────────┐
│  Scanner Registry │ │  Config   │ │  Baseline        │
│  scanner.RunAll() │ │  Ignore   │ │  Save/Load/Diff  │
│  17 modules       │ │  List     │ │  JSON snapshots   │
│  parallel via     │ │  Filter   │ │                   │
│  errgroup         │ │           │ │                   │
└────────┬─────────┘ └─────┬─────┘ └─────────┬─────────┘
         │                 │                  │
         ▼                 ▼                  ▼
┌──────────────────────────────────────────────────────────┐
│              []types.Finding                              │
│  Scanner, Severity, Title, Path, Evidence, MITRE          │
└──────────────────────────┬───────────────────────────────┘
                           │
              ┌────────────┼────────────────┐
              ▼            ▼                ▼
┌──────────────────┐ ┌──────────┐ ┌──────────────────┐
│  Terminal Report  │ │  JSON    │ │  UI (banner,     │
│  Color-coded      │ │  Report  │ │  spinner, colors)│
│  severity groups  │ │  stdout  │ │                   │
└──────────────────┘ └──────────┘ └──────────────────┘
```

### Component Breakdown

**CLI Layer (internal/cli/)**
- Purpose: Parse flags, dispatch to scan or baseline workflows, format output
- Responsibilities: Flag validation, severity filtering, output mode selection
- Interfaces: Calls scanner.OpenRoot(), scanner.RunAll(), config.LoadIgnoreFile(), baseline.Save/Load/Diff()

**Scanner Registry (internal/scanner/scanner.go)**
- Purpose: Collect all scanner modules and run them in parallel
- Responsibilities: Registration at init time, goroutine coordination, merging and sorting the results
- Interfaces: Defines the Scanner interface, exposes Register(), All(), and RunAll()

**File Access (internal/scanner/root.go)**
- Purpose: Give every scanner the same safe view of the filesystem under --root
- Responsibilities: Resolving links inside the root, reading regular files up to a size limit, expanding wildcards, finding home directories and the hostname, recording what was not read in full
- Interfaces: OpenRoot() returns a *Root with ReadLines(), Checksum(), ListFiles(), Glob(), FindUserDirs(), Hostname() and Skipped()

**Pattern Engine (internal/scanner/patterns.go)**
- Purpose: Centralized regex matching for suspicious content across all scanners
- Responsibilities: Compiled pattern definitions, severity ranking, single-function match API
- Interfaces: MatchLine() returns (matched, severity, label)

**Config (internal/config/)**
- Purpose: Load and apply ignore rules to suppress known-good findings
- Responsibilities: YAML-like file parsing with an error for every line it cannot use, finding filtering by path/scanner/title

**Baseline (internal/baseline/)**
- Purpose: Persist scan results and compute diffs between snapshots
- Responsibilities: JSON serialization, composite-key deduplication

**Report (internal/report/)**
- Purpose: Render findings as colored terminal output or structured JSON
- Responsibilities: Color mapping, evidence truncation, making control characters visible, listing locations that were not read, summary statistics

**UI (internal/ui/)**
- Purpose: Terminal presentation (banner, spinner, colors, symbols)
- Responsibilities: ANSI color functions, braille spinner animation, staying quiet when the output is not a terminal

## Data Flow

### Scan Command Flow

Step by step walkthrough of what happens when the user runs `sentinel scan`:

```
1. main.go imports internal/scanner (blank import)
   All 17 scanner init() functions call Register()
   Registry now holds 17 Scanner implementations

2. cobra parses the flags and calls runScan() in cli/scan.go
   An unknown --min-severity is an error before runScan() starts
   scanner.OpenRoot() and config.LoadIgnoreFile() stop here on an error
   runScanners() prints the banner and starts the spinner,
   unless --json is set

3. scanner.RunAll(root) launches 17 goroutines via errgroup
   Each goroutine calls scanner.Scan(root)
   Each scanner reads files through root, applies MatchLine()
   Findings collected under mutex into shared slice, then sorted
   root remembers every location that was not read in full

4. ignoreList.Filter(findings)
   Removes any findings matching ignore rules

5. filterBySeverity(findings, minSev)
   Drops findings below the requested threshold

6. types.Tally(filtered) counts per-severity totals

7. report.PrintTerminal() or report.PrintJSON()
   Terminal: color-code, list root.Skipped(), print summary
   JSON: encode ScanResult to stdout
```

### Baseline Diff Flow

```
1. baseline save: RunAll() → baseline.Save()
   Serializes findings + hostname + version to JSON file

2. baseline diff: baseline.Load() → RunAll() → baseline.Diff()
   Loads saved snapshot
   Runs fresh scan
   Builds map of known findings by scanner, path, title and evidence
   Returns only findings not present in baseline

3. Apply ignore-list filter and severity filter
   Same pipeline as regular scan
```

## Design Patterns

### Scanner Registry Pattern

**What it is:**
A central registry that scanners add themselves to during package initialization, decoupling the registry from knowledge of specific scanner implementations.

**How it works:**

Each scanner module (systemd.go, cron.go, etc.) calls Register() in its init() function:

```go
func init() {
    Register(&SystemdScanner{})
}
```

The registry is just a slice:

```go
var registry []Scanner

func Register(s Scanner) {
    registry = append(registry, s)
}
```

The main.go entry point imports the scanner package with a blank import:

```go
import _ "github.com/CarterPerez-dev/sentinel/internal/scanner"
```

This triggers all init() functions in the scanner package, populating the registry before main() runs.

**Why we chose it:**
Adding a new scanner requires zero changes to existing code. Create the file, implement the Scanner interface, call Register() in init(). No switch statements, no factory functions, no configuration files. The Go compiler handles discovery.

**Trade-offs:**
- Pros: Zero-touch registration, impossible to forget to register (it's in the same file as the scanner)
- Cons: Init-time side effects, registration order depends on filename sort order (irrelevant since scanners run in parallel)

### Parallel Execution with errgroup

**What it is:**
All 17 scanners run concurrently in separate goroutines, coordinated by golang.org/x/sync/errgroup.

**How it works:**

```go
var (
    mu  sync.Mutex
    all []types.Finding
    g   errgroup.Group
)

for _, s := range registry {
    g.Go(func() error {
        results := s.Scan(root)
        mu.Lock()
        all = append(all, results...)
        mu.Unlock()
        return nil
    })
}

_ = g.Wait()
slices.SortFunc(all, compareFindings)
```

Each scanner goroutine independently reads its set of files, applies pattern matching, and collects findings. The mutex protects the shared findings slice. errgroup.Wait() blocks until all goroutines complete.

**Why we chose it:**
Scanners are I/O-bound (reading files from disk). Running them in parallel means the total scan time is roughly the time of the slowest scanner, not the sum of all 17. On a system with SSDs, this cuts scan time dramatically.

**Trade-offs:**
- Pros: Near-linear speedup for I/O-bound work, simple coordination
- Cons: Findings arrive in a different order on every run. RunAll() sorts them at the end, by severity first. An unchanged system then gives the same list every time, and a text diff of two baselines shows only real changes

### Severity-Ranked Pattern Matching

**What it is:**
A single function MatchLine() that tests a line of text against all 18 patterns and returns the highest-severity match.

**How it works:**

```go
func MatchLine(line string) (matched bool, sev Severity, label string) {
    best := SeverityInfo
    for _, p := range SuspiciousPatterns {
        if p.Pattern.MatchString(line) {
            if !matched || p.Severity > best {
                best = p.Severity
                label = p.Label
            }
            matched = true
        }
    }
    return matched, best, label
}
```

When a line matches multiple patterns (a curl piped to bash matches both NetworkToolPattern and DownloadExecPattern), only the highest severity is reported. This prevents double-counting and ensures findings reflect the most dangerous interpretation.

**Why we chose it:**
Centralizing patterns means scanners don't duplicate regex definitions. Adding a new pattern to the engine automatically applies it everywhere: systemd, cron, profile, udev, and every other scanner that calls MatchLine().

## Layer Separation

```
┌────────────────────────────────────┐
│    Layer 1: pkg/types              │
│    - Domain types only             │
│    - No imports from internal      │
└────────────────────────────────────┘
           ↓
┌────────────────────────────────────┐
│    Layer 2: internal/scanner       │
│    - File I/O and pattern matching │
│    - Returns []types.Finding       │
│    - No knowledge of CLI or output │
└────────────────────────────────────┘
           ↓
┌────────────────────────────────────┐
│    Layer 3: internal/cli           │
│    - Orchestrates scan pipeline    │
│    - Applies filters               │
│    - Dispatches to report layer    │
└────────────────────────────────────┘
           ↓
┌────────────────────────────────────┐
│    Layer 4: internal/report + ui   │
│    - Presentation only             │
│    - Terminal colors, JSON encoding│
└────────────────────────────────────┘
```

### What Lives Where

**pkg/types:** Severity constants, Finding struct, ScanResult struct. Imported by everything. Imports nothing internal.

**internal/scanner:** The Scanner interface and all 17 implementations, pattern engine, file access, registry. Imports only pkg/types. Has no knowledge of CLI flags, output format, or filtering.

**internal/config:** Ignore-list loading and filtering. Imports pkg/types.

**internal/baseline:** Snapshot persistence and diff computation. Imports pkg/types.

**internal/cli:** Cobra command definitions, flag parsing, scan orchestration. Imports scanner, config, baseline, report, ui.

**internal/report + ui:** Terminal formatting, JSON encoding, color functions, spinner. Imports pkg/types and ui.

## Data Models

### Finding

```go
type Finding struct {
    Scanner  string   `json:"scanner"`
    Severity Severity `json:"severity"`
    Title    string   `json:"title"`
    Path     string   `json:"path"`
    Evidence string   `json:"evidence"`
    MITRE    string   `json:"mitre"`
}
```

**Fields:**
- `Scanner`: Which module produced this finding ("systemd", "cron", "ssh", etc.)
- `Severity`: Enum from Info (0) to Critical (4), serializes as int in JSON
- `Title`: Human-readable description of what was found
- `Path`: The file containing the finding, as the scanned system names it, so without the directory given by `--root`
- `Evidence`: The actual line or content that triggered the finding. The terminal report shortens it and writes control characters as visible escapes; the finding itself keeps the full text, because the baseline comparison relies on it
- `MITRE`: ATT&CK technique ID (e.g., "T1543.002")

### ScanResult

```go
type ScanResult struct {
    Version    string        `json:"version"`
    ScanTime   time.Time     `json:"scan_time"`
    Hostname   string        `json:"hostname"`
    Root       string        `json:"root"`
    Findings   []Finding     `json:"findings"`
    Summary    SeverityCount `json:"summary"`
    Skipped    []SkippedPath `json:"skipped"`
    DurationMs int64         `json:"duration_ms"`
}
```

This is the complete output of a scan, used by both the terminal renderer and JSON encoder. All three commands print it with `--json`; for `baseline save` it holds what was saved, for `baseline diff` only what is new. It includes metadata (version, hostname, scan root, timing) alongside the findings and pre-computed severity counts.

`Hostname` is the name of the scanned system. For a mounted image that is the one in its `/etc/hostname`, or `unknown` when there is none.

`Findings` is never null in the JSON output. Go encodes a nil slice as `null`, and `jq '.findings[]'` fails on that, so `PrintJSON()` replaces it with an empty list. Otherwise a script would break on exactly the systems that are clean.

`Skipped` holds a path and a reason for every location that exists but was not read in full. An empty findings list means "clean" only when this list is empty too, so anything that consumes the JSON should check both.

### Scanner Interface

```go
type Scanner interface {
    Name() string
    Scan(root *Root) []types.Finding
}
```

Every scanner module implements this two-method interface. It lives in the scanner package, next to the Root type it depends on. Name() returns a human-readable identifier. Scan() receives the filesystem to look at and returns all findings. Root enables scanning mounted filesystems, chroots, or test fixture directories instead of the live system: a scanner asks for `/etc/crontab` and never learns where that file really is.

## Design Decisions

### Why a Flat Scanner Package Instead of Sub-Packages

All 17 scanners live in `internal/scanner/` as separate files in the same package. An alternative would be `internal/scanner/systemd/`, `internal/scanner/cron/`, etc.

**What we chose:** Single package with one file per scanner.

**Why:** Scanners share file access (Root with ReadLines, ListFiles, FindUserDirs), helpers such as ScanFileForPatterns, the pattern engine (MatchLine, all patterns), and the registry (Register). Putting them in separate packages would require exporting all of these or creating a shared utilities package. A single package keeps the shared code unexported and co-located.

**Trade-offs:** The scanner package has many files, but each file is self-contained and focused. The init() registration pattern means there's no central "list of scanners" to maintain.

### Why No External Dependencies for Scanning Logic

The scanner package uses only the standard library (os, io, path/filepath, strings, regexp and the like) plus pkg/types. The only external dependencies are in the CLI and UI layers (cobra, fatih/color) and the concurrency layer (errgroup).

**Why:** The scanning logic must be trustworthy. External dependencies in the detection path could introduce supply chain risk. Keeping the core detection engine dependency-free means it can be audited by reading Go standard library code.

### Why Root Follows Links Itself

Suppose you mount a suspect disk at `/mnt/target`, and it contains this link:

```
/mnt/target/etc/cron.d/job -> /opt/.hidden/job
```

On the suspect machine that link leads to `/opt/.hidden/job` on the suspect disk. If the scanner simply opens it, the kernel starts again at the real root and looks for `/opt/.hidden/job` on *your* machine. The backdoor is missed. Worse, if your machine has a file at that path, its content is reported as if it came from the target.

**What we chose:** Root walks the path one component at a time, reads each link itself, and starts again at the top of the target when the link is absolute. `..` stops at the top, and more than 40 links count as a loop, the same limit the kernel uses.

**Alternatives:** Go's `os.Root` also keeps file access inside a directory, but it treats an absolute link as an escape and refuses it, so the file would still be missed. `chroot` would work, but needs root and a scanner binary inside the target.

### Why Findings Keep the Target's Paths

A backdoor on the disk from the last example has two names: `/etc/cron.d/job` on the suspect machine and `/mnt/target/etc/cron.d/job` on yours.

**What we chose:** Findings and skipped locations carry the first one, and `ScanResult.Root` says where the target is mounted. The terminal report puts the two together, because there somebody wants to open the file.

**Why:** A path is not only shown, it is also compared. An ignore rule for `/etc/cron.d/certbot` should work on the live system and on a copy of its disk. A baseline taken under one mount point should still fit when the disk is mounted somewhere else. If the mount point were part of the path, neither would match anything, and nobody would be told why.

**Trade-offs:** A script that opens the reported files has to put `root` in front of `path` itself. Without it, the script would look at the files of the machine it runs on.

### Why Root Opens Regular Files Only

A scan for persistence usually runs as root and reads files that other people control. `mkfifo ~/.bashrc` is enough to make a careless reader wait forever, and `ln -s /dev/urandom ~/.bash_login` gives it a file without an end.

**What we chose:** Root refuses anything but a regular file, reads at most 4 MiB of each, and puts what it refused on the skipped list with a reason. A checksum may cover up to 64 MiB. It needs no memory for the content, and a systemd generator can be a compiled program instead of a short script. The one of podman has more than 2 MB. A link to `/dev/null` is the exception: it is the documented way to mask a unit or a udev rule, so it counts as an empty file.

**Trade-offs:** The rest of a file over 4 MiB is not examined. The report says so instead of leaving it out silently.

### Why Compiled Regexes in Package-Level Variables

Patterns like `ReverseShellPattern` and `DownloadExecPattern` are compiled once at package initialization as `var` declarations with `regexp.MustCompile()`. An alternative would be compiling them on first use or passing them as parameters.

**Why:** Regexes are compiled exactly once when the package loads. Every subsequent MatchLine() call uses the compiled automaton. Package-level vars are safe for concurrent reads, and all writes happen before main() runs.

**The exception:** A row of the pattern table needs only a `MatchString(line string) bool` method, which `*regexp.Regexp` happens to have. The alias check is a function instead. It has to compare the name of an alias with the command inside it, and Go's regular expressions cannot refer back to what they already matched. That is the price for a guarantee: they run in linear time, so nobody can stall the scanner with a cleverly built line. A function has to keep that promise by itself. This one looks inside quoted text, which can hold more quoted text, and it follows each piece only once. With two calls per piece, a line of 40 KB with fourteen levels of quotes would keep it busy for a quarter of a minute.

### Why the PAM Scanner Follows the Rules

Most scanners judge one command or one directive at a time. For PAM that is not enough, because the same `pam_permit.so` line is harmless in one file and a backdoor in another.

**What we chose:** `pamstack.go` puts the auth rules of a service together, includes and all, and follows them the way libpam does. A finding means that a user without valid credentials would get in.

**Alternatives:** Reporting every `pam_permit.so` line is one `strings.Contains()` call, and it puts a false alarm on each Debian and Ubuntu system. Looking for a `pam_deny.so` line in front of it is short as well, but one changed jump count in another line gets around that.

**Trade-offs:** This is the largest piece of logic behind a single finding, and it repeats rules that libpam already implements. Calling libpam itself is not an option. It does not judge a stack, it runs the modules in it, including any that the attacker put there. It would also end the static build.

## Extensibility

### Adding a New Scanner

1. Create a new file in internal/scanner/ (e.g., `docker.go`)
2. Define a struct that implements Scanner:
   ```go
   type DockerScanner struct{}

   func (d *DockerScanner) Name() string { return "docker" }
   func (d *DockerScanner) Scan(root *Root) []types.Finding { ... }
   ```
   Read files with `root.ReadLines("/etc/docker/daemon.json")`, never with `os.Open`. Links, unreadable files and `--root` are then handled for you. If your list of directories contains both `/lib/...` and `/usr/lib/...`, pass it through `root.Distinct()`. On most systems these two are the same directory, and every finding in it would show up twice. `Distinct()` keeps the first of two names for one place, so put the one people know in front.
3. Register in init():
   ```go
   func init() { Register(&DockerScanner{}) }
   ```
4. Create test file `docker_test.go` with testdata fixtures
5. Link a malicious fixture to its real path inside testdata, for example `testdata/etc/docker/daemon.json`
6. Add the scanner to the table in README.md and to `techniques` in `scanner_test.go`, both with its ATT&CK ID

No other code needs to change. The registry discovers the scanner automatically, and `sentinel --help` lists it. The tests in `scanner_test.go` fail until steps 5 and 6 are done. One scans testdata and expects a finding from every scanner. The others compare the ID on each finding and the rows of the README with `techniques`. The IDs in there are written out and not taken from the scanners, so a wrong constant in a scanner does not confirm itself.

### Adding a New Pattern

Add to `internal/scanner/patterns.go`:

```go
var NewPattern = regexp.MustCompile(`...`)
```

Add to the SuspiciousPatterns slice:

```go
{NewPattern, types.SeverityHigh, "description of what this detects"},
```

Every scanner that calls MatchLine() or ScanFileForPatterns() will immediately start checking for the new pattern.

## Key Files Reference

- `cmd/sentinel/main.go` - Entry point, blank import triggers scanner registration
- `pkg/types/types.go` - All domain types (Finding, Severity, ScanResult)
- `internal/scanner/scanner.go` - Scanner interface, registry and parallel RunAll()
- `internal/scanner/root.go` - File access below --root, home directories, skipped locations
- `internal/scanner/patterns.go` - All 18 patterns and MatchLine()
- `internal/scanner/helpers.go` - Shared line handling and ScanFileForPatterns()
- `internal/scanner/shell.go` - Reads shell scripts by the command instead of by the line
- `internal/scanner/envfile.go` - Finds the environment files that systemd units name
- `internal/scanner/pamstack.go` - Follows the auth rules of a PAM service the way libpam does
- `internal/cli/root.go` - Cobra root command and global flags
- `internal/cli/scan.go` - Scan subcommand orchestration
- `internal/cli/baseline.go` - Baseline save/diff subcommands
- `internal/baseline/baseline.go` - JSON snapshot persistence and diff
- `internal/config/config.go` - Ignore-list loading and filtering

## Next Steps

Now that you understand the architecture:
1. Read [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) for a walkthrough of the pattern engine, scanner implementations, and baseline diffing code
2. Try running `sentinel scan --root testdata` and trace the output back to the scanner source code to see the architecture in action
