<!-- © AngelaMos | 2026 | 02-ARCHITECTURE.md -->

# System Architecture

This document breaks down how cisaudit is designed, how data flows through the system, and why the modular architecture makes it straightforward to add new controls, output formats, and benchmark versions.

---

## High Level Architecture

```
┌──────────────────────────────────────────────────────────┐
│                    cisaudit.sh (entry point)              │
│  Parse CLI args  →  Load modules  →  Orchestrate audit   │
└────────────────┬──────────────────────────┬──────────────┘
                 │                          │
    ┌────────────▼────────────┐  ┌──────────▼──────────────┐
    │   controls/             │  │   lib/                   │
    │   registry_data.sh      │  │   constants.sh           │
    │                         │  │   utils.sh               │
    │   109 register_control  │  │   registry.sh            │
    │   calls and the table   │  │   engine.sh              │
    │   of CIS numbers        │  │   baseline.sh            │
    └────────────┬────────────┘  │   report_terminal.sh     │
                 │               │   report_json.sh         │
                 │               │   report_html.sh         │
    ┌────────────▼────────────┐  └──────────────────────────┘
    │   checks/               │
    │   00_shared.sh          │
    │   01_initial_setup.sh   │
    │   02_services.sh        │
    │   03_network.sh         │
    │   04_logging.sh         │
    │   05_access.sh          │
    │   05_access_password.sh │
    │   06_maintenance.sh     │
    │                         │
    │   check_X_Y_Z()         │
    │   functions that        │
    │   inspect the system    │
    │   and call              │
    │   record_result()       │
    └─────────────────────────┘
```

### Component Breakdown

**cisaudit.sh (Entry Point)**
- Parses command-line arguments into global variables and rejects values it does not know
- Sources all library modules, control definitions, and check functions
- Orchestrates the audit: detect OS, run checks, compute scores, emit report
- Handles baseline save/diff and threshold exit codes

**controls/registry_data.sh (Control Registry)**
- Contains 109 `register_control` calls, one for each control
- Each call specifies: control ID, section name, title, level, scored status, description, and remediation command
- `CTRL_CIS_ID` maps each control ID to the number of the matching recommendation in the CIS benchmark, or to `none`
- This is the single source of truth for what the tool audits

**checks/*.sh (Check Functions)**
- One file per section, two for Section 5, plus `00_shared.sh` for helpers that several sections use
- Each section file contains `check_X_Y_Z()` functions that inspect the system and call `record_result()`
- Check functions read config files, query sysctl values, verify file permissions, and test for installed packages

**lib/ (Core Libraries)**
- `constants.sh`: Version, benchmark name, ANSI color codes, status codes, section names
- `utils.sh`: Logging, OS detection, file read helpers, unreadable files, sysctl helpers, service/package queries, open ports, number and permission comparisons, safe output of text from the audited system
- `registry.sh`: `register_control()` and `record_result()` functions, result storage
- `engine.sh`: Score computation by section, by level, and overall
- `report_*.sh`: Three output formatters (terminal, JSON, HTML)
- `baseline.sh`: Save results as JSON, load and diff against a previous baseline

---

## Data Flow

### Full Audit Flow

Step by step walkthrough of what happens when you run `sudo cisaudit -l 1 -f json -o report.json`:

```
1. cisaudit.sh starts
   └─ source lib/constants.sh, utils.sh, registry.sh, engine.sh
   └─ source lib/report_*.sh, baseline.sh
   └─ source controls/registry_data.sh (populates CTRL_* arrays)
   └─ source checks/*.sh (defines check_X_Y_Z functions)

2. parse_args() processes CLI arguments
   └─ OPT_LEVEL="1", OPT_FORMAT="json", OPT_OUTPUT="report.json"
   └─ validate_args() exits 2 if a level, format, category, threshold,
      or test root is not valid
   └─ With -b, load_baseline() reads the baseline, or exits 2 if it is
      missing or holds no results

3. detect_os() reads /etc/os-release
   └─ DETECTED_ID="debian", DETECTED_VERSION="12"
   └─ A value that the file does not have becomes "unknown"

4. run_checks() iterates REGISTERED_IDS[]
   └─ For each control ID:
       ├─ should_run_check() filters by level and category
       ├─ Calls check_X_Y_Z() function via CTRL_CHECK_FN lookup
       └─ check function calls record_result(id, status, evidence)
           └─ Appends to RESULT_STATUS[], RESULT_EVIDENCE[], RESULT_ORDER[]
           └─ Increments TOTAL_PASS/FAIL/WARN/SKIP counters

5. compute_scores() aggregates results
   └─ Counts all results per section → SECTION_PASS[], SECTION_FAIL[], ...
   └─ Computes SCORE_BY_SECTION[], SCORE_LEVEL1, SCORE_LEVEL2, and
      SCORE_OVERALL from the controls that are scored

6. generate_report() dispatches to emit_json_report()
   └─ Iterates RESULT_ORDER[] and SECTION_ORDER[]
   └─ Prints JSON with metadata, summary, sections, controls
   └─ Writes to report.json via OPT_OUTPUT

7. Baseline
   └─ With -b, compare_with_baseline() prints what changed
   └─ With -s, save_baseline() writes the new results afterwards

8. Threshold check: if SCORE_OVERALL < OPT_THRESHOLD, exit 1
```

### Control Registration Flow

Every control follows the same path from definition to result:

```
registry_data.sh                    checks/0X_section.sh
       │                                   │
register_control(                    check_1_1_1() {
  "1.1.1",                              status = PASS
  "Initial Setup",                       evidence = ""
  "Ensure cramfs disabled",              # inspect system
  "1", "yes",                            # ...
  "description...",                      record_result(
  "remediation..."                         "1.1.1",
)                                          status,
       │                                   evidence
       ▼                                 )
CTRL_TITLE["1.1.1"]                  }
CTRL_SECTION["1.1.1"]                     │
CTRL_LEVEL["1.1.1"]                       ▼
CTRL_SCORED["1.1.1"]              RESULT_STATUS["1.1.1"]
CTRL_DESCRIPTION["1.1.1"]        RESULT_EVIDENCE["1.1.1"]
CTRL_REMEDIATION["1.1.1"]        RESULT_ORDER += "1.1.1"
CTRL_CHECK_FN["1.1.1"]           TOTAL_PASS++
  = "check_1_1_1"
```

The naming convention is automatic. `register_control "1.1.1"` generates the function name `check_1_1_1` by replacing dots with underscores. The check function must exist with that exact name, or the engine logs a SKIP with "Check function check_1_1_1 not implemented."

---

## Design Patterns

### Registry Pattern

The core architectural pattern is a control registry. All 109 controls are registered through a single function (`register_control`) into associative arrays. `run_checks` does not hardcode any control logic. It iterates `REGISTERED_IDS[]`, looks up the check function name from `CTRL_CHECK_FN[]`, and calls it dynamically.

This pattern means:
- Adding a new control takes a `register_control` call, an entry in `CTRL_CIS_ID`, and a `check_X_Y_Z` function
- The engine, reporters, and baseline modules are completely independent of which controls exist
- Controls can be added or removed without modifying any core code

```bash
register_control "1.1.1" \
    "Initial Setup" \
    "Ensure mounting of cramfs is disabled" \
    "1" \
    "yes" \
    "The cramfs filesystem type is..." \
    "echo 'install cramfs /bin/true' >> /etc/modprobe.d/cramfs.conf && ... && modprobe -r cramfs"
```

This call populates seven associative arrays and one indexed array. The function name is derived from the ID: `check_1_1_1`.

The last argument is the fix that the report prints when the control fails. A fix has to make its own control pass, and must not lock the administrator out or keep the machine from booting. `test_remediation.sh` holds the fixes to that: it runs them in a temporary directory tree and then runs the check again.

### Strategy Pattern for Reporters

Three reporter modules (`report_terminal.sh`, `report_json.sh`, `report_html.sh`) each expose a single entry function: `emit_terminal_report`, `emit_json_report`, `emit_html_report`. The `generate_report` function in `cisaudit.sh` dispatches to the correct one based on `OPT_FORMAT`.

Each reporter reads the same global state (RESULT_STATUS, RESULT_EVIDENCE, SCORE_BY_SECTION, etc.) and transforms it into a different format. They share almost no code because each output format has fundamentally different structure.

Adding a new format (CSV, SARIF, Markdown) means writing one new file with one `emit_X_report` function. In `cisaudit.sh`, source the file, add a case to `generate_report`, and add the name to the format check in `validate_args`. Nothing else changes.

### SYSROOT Abstraction

Every path that a check reads starts with the `SYSROOT` variable. Helper functions add it:

```bash
file_exists() {
    [[ -f "${SYSROOT}${1}" ]]
}

read_file() {
    local path="${SYSROOT}${1}"
    if [[ -f "$path" && -r "$path" ]]; then
        cat "$path"
    else
        return 1
    fi
}

get_sysctl() {
    local param="$1"
    local proc_path="${SYSROOT}/proc/sys/${param//\.//}"
    if [[ -r "$proc_path" ]]; then
        cat "$proc_path"
        return 0
    fi
    # ...
}
```

When `SYSROOT="/"`, these functions access the real system. When `SYSROOT="testdata/fixtures"`, they access the mock filesystem. This single abstraction enables the entire test suite to run without root and without a live system.

`-t` accepts any directory. `validate_args` recognizes every spelling of the root directory (`/`, `//`, `/.`) and sets `SYSROOT="/"`, so those audit the live system.

A directory tree does not hold everything. Ownership and permissions do not survive a copy, so the checks for them record SKIP in a test root. The same goes for facts that only a running system has, such as the loaded firewall rules.

### Unreadable Is Not Empty

Without root, `read_file` returns nothing for `/etc/shadow`. A check that looks for forbidden entries would then find none and report PASS. A directory that the current user may not enter hides its files in the same way, and the service they belong to would count as not installed. Before a check concludes anything from text or a file that is not there, it calls `_require_readable` with the paths it depends on:

```bash
_require_readable "$id" "/etc/modprobe.d/*.conf" || return 0
```

If the current user cannot read one of them, the control is recorded as SKIP, and the evidence names the file. A verdict that the readable files already prove is still reported. A loaded kernel module fails its control, for example, even when `/etc/modprobe.d` is unreadable.

---

## Layer Separation

```
┌──────────────────────────────────────┐
│  Layer 1: CLI / Orchestration        │
│  cisaudit.sh                         │
│  - Parses arguments                  │
│  - Controls execution order          │
│  - Does NOT inspect the system       │
└──────────────────────────────────────┘
           ↓
┌──────────────────────────────────────┐
│  Layer 2: Control Definitions        │
│  controls/registry_data.sh           │
│  - Declares what to check            │
│  - Contains no check logic           │
│  - Pure metadata                     │
└──────────────────────────────────────┘
           ↓
┌──────────────────────────────────────┐
│  Layer 3: Check Functions            │
│  checks/01_initial_setup.sh ...      │
│  - Inspects the system               │
│  - Calls record_result()             │
│  - Does NOT format output            │
└──────────────────────────────────────┘
           ↓
┌──────────────────────────────────────┐
│  Layer 4: Scoring and Reporting      │
│  lib/engine.sh, report_*.sh          │
│  - Computes scores from results      │
│  - Formats output                    │
│  - Does NOT know what was checked    │
└──────────────────────────────────────┘
```

### Why Layers?

- **Testability**: Check functions can be tested against mock filesystems without involving the CLI layer. The scoring engine can be tested with synthetic result data without running any checks.
- **Extensibility**: A new CIS benchmark version means updating Layer 2 (control definitions) and Layer 3 (check functions). Layers 1 and 4 are unchanged.
- **Separation of concerns**: A check function never touches formatting. A reporter never touches the filesystem. Each module has one job.

---

## Data Models

cisaudit uses Bash associative arrays as its data model. There are no external data stores.

### Control Registry (populated by register_control)

```
CTRL_TITLE["1.1.1"]       = "Ensure mounting of cramfs is disabled"
CTRL_SECTION["1.1.1"]     = "Initial Setup"
CTRL_LEVEL["1.1.1"]       = "1"
CTRL_SCORED["1.1.1"]      = "yes"
CTRL_DESCRIPTION["1.1.1"] = "The cramfs filesystem type is..."
CTRL_REMEDIATION["1.1.1"] = "echo 'install cramfs /bin/true' >> ..."
CTRL_CHECK_FN["1.1.1"]    = "check_1_1_1"
REGISTERED_IDS[]           = ("1.1.1" "1.1.2" "1.1.3" ...)
```

`registry_data.sh` assigns the CIS numbers in one table of their own:

```
CTRL_CIS_ID["1.1.1"]      = "1.1.1.1"
CTRL_CIS_ID["1.1.8"]      = "none"
```

### Result Storage (populated by record_result)

```
RESULT_STATUS["1.1.1"]    = "PASS"
RESULT_EVIDENCE["1.1.1"]  = "cramfs disabled via /etc/modprobe.d/cramfs.conf"
RESULT_ORDER[]            = ("1.1.1" "1.1.2" ...)
TOTAL_PASS                = 76
TOTAL_FAIL                = 19
TOTAL_WARN                = 6
TOTAL_SKIP                = 8
```

### Score Aggregation (populated by compute_scores)

```
SECTION_PASS["Initial Setup"]    = 16
SECTION_FAIL["Initial Setup"]    = 2
SCORE_BY_SECTION["Initial Setup"] = "88.9"
SCORE_OVERALL                    = "80.0"
SCORE_LEVEL1                     = "82.5"
SCORE_LEVEL2                     = "75.0"
```

---

## Test Architecture

### Fixture-Based Testing

The test suite runs checks against two mock filesystems:

```
testdata/
├── fixtures/          # Hardened system (most checks PASS)
│   ├── etc/
│   │   ├── modprobe.d/    # cramfs.conf, dccp.conf, etc.
│   │   ├── ssh/sshd_config
│   │   ├── pam.d/
│   │   ├── audit/rules.d/cis.rules
│   │   ├── sysctl.conf
│   │   ├── fstab
│   │   ├── passwd, shadow, group, gshadow
│   │   └── ...
│   └── proc/sys/          # Simulated /proc values
│       ├── kernel/randomize_va_space  (contains "2")
│       ├── net/ipv4/ip_forward        (contains "0")
│       └── ...
│
└── fixtures_fail/     # Unhardened system (most checks FAIL)
    ├── etc/
    │   ├── modprobe.d/    # empty
    │   ├── ssh/sshd_config (PermitRootLogin yes, etc.)
    │   └── ...
    └── proc/sys/          # Insecure values
        ├── net/ipv4/ip_forward  (contains "1")
        └── ...
```

Each `/proc/sys/` parameter is a plain file containing the expected value. The `get_sysctl` function reads the file at `${SYSROOT}/proc/sys/net/ipv4/ip_forward` instead of calling `sysctl -n net.ipv4.ip_forward`. This lets the test fixtures simulate kernel parameters without running on a real kernel.

### Test Framework

The tests use a small custom framework. `test_runner.sh` finds and runs them, and `test_helpers.sh` provides the assertions:

```bash
assert_status "1.1.1" "$STATUS_PASS"
assert_evidence_contains "1.1.1" "cramfs disabled"
assert_json_valid "$json_output"
```

`assert_control` runs a check and asserts its status and evidence in one call. `assert_equals`, `assert_contains`, and `assert_missing` cover the tests that run `cisaudit.sh` and `install.sh` as separate programs.

Tests follow a consistent pattern:

```bash
test_1_1_1_pass() {
    CURRENT_TEST="test_1_1_1_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_1_1_1
    assert_status "1.1.1" "PASS"
    assert_evidence_contains "1.1.1" "cramfs"
}

test_1_1_1_fail() {
    CURRENT_TEST="test_1_1_1_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_1_1_1
    assert_status "1.1.1" "FAIL"
    assert_evidence_contains "1.1.1" "cramfs"
}
```

Each test resets the result state via `setup_test`, sets `SYSROOT` to the appropriate fixture directory, calls the check function, and asserts the expected status. Where one line per control is enough, `assert_both_fixtures` does the same for a whole list of them.

Two fixtures cannot hold every configuration worth testing. A test that needs a different file calls `setup_test_root`, which copies `fixtures/` to a temporary directory, and changes the copy with `write_root_file`. A check that only works on a live system runs against stand-ins: `stub_output` puts a script first on `PATH` that prints saved output of `ss`, `iptables`, or `sshd`. The runner removes the copy and the stand-ins after each test.

Two test files cover the control definitions themselves. `test_registry.sh` checks that every control has a check function and a CIS number or `none`, and that the control counts in this documentation are right. `test_remediation.sh` applies the printed fixes in a temporary directory tree and checks that their controls pass afterwards.

---

## Security Architecture

### Threat Model

**What we protect against:**
1. Misconfigured Linux systems going into production without hardening
2. Configuration drift where a system's hardening regresses over time (detected via baseline comparison)
3. Compliance gaps where an organization does not know which of these controls they pass or fail

**What we do NOT protect against:**
- Runtime exploitation of services (this is an audit tool, not an IDS)
- Active attacks in progress (cisaudit is a point-in-time snapshot, not continuous monitoring)
- Misrepresentation of results (someone could modify fixture files to fake a passing audit)

### Defense in the Tool Itself

- `cisaudit.sh` sets `set -euo pipefail` for itself and everything it sources: it stops on undefined variables, pipe errors, and uncaught errors
- `json_escape` and `html_escape` prevent injection in JSON and HTML reports. `json_escape` also keeps the report valid when a scanned file contains control characters or bytes that are not UTF-8
- A terminal acts on escape sequences, wherever they come from. `printable` replaces every control character in evidence and in the OS name with `?` before it is shown, so a scanned file cannot rewrite the operator's screen or window title. Letters outside ASCII stay as they are
- A value read from the audited system must match a pattern for plain numbers before it reaches `(( ))`. Bash executes a command substitution inside such a value, so `MaxAuthTries` in a scanned `sshd_config` could otherwise run a command as root. `range_error` in `utils.sh` does the check
- An option value that would audit nothing, such as `-l 3` or a missing test root, exits 2 instead of printing an empty report. So does a baseline that is missing or holds no results, because a comparison with nothing would look like one without regressions
- A file that the current user cannot read is not taken for an empty one. The control is reported as SKIP instead
- `install.sh` copies the tool instead of linking to the clone. When it needs sudo to write to `/usr/local`, `sudo cisaudit` runs files that only root can change
- `SYSROOT` defaults to `/` so the tool cannot accidentally audit a test fixture when run as root without `-t`
- The tool never modifies the system. It is read-only by design. All check functions use `grep`, `cat`, `stat`, and `sysctl` to inspect without changing state, and the fixes are printed, not run. The only files it writes are the ones named with `-o` and `-s`

---

## Design Decisions

### Why Bash?

CIS auditing needs to run on minimal systems where Python, Ruby, or Go might not be installed. Bash is present on every Debian and Ubuntu system. The tool has zero external dependencies beyond the utilities that come with it (grep, awk, sed, stat, date, iconv). This means it can run on a freshly provisioned server before any configuration management or package installation has occurred. It needs Bash 4.2, the first version with `declare -g`, and `cisaudit.sh` checks for that before it does anything else.

The trade-off is that Bash's associative arrays are slower than hash tables in compiled languages, and string manipulation is verbose. For 109 controls, the performance difference is negligible. An audit takes about one second, on the test fixtures as well as on a live Debian 12.

### Why Not Use Existing Tools?

Tools like OpenSCAP and Lynis cover far more than this project does. This project exists as a learning resource that demonstrates how compliance auditing works from first principles. OpenSCAP uses XCCDF/OVAL XML definitions that are difficult to read. Lynis is a set of shell scripts too, with about 40 files of tests for many Unix systems, but it follows its own list of tests instead of a benchmark. cisaudit is intentionally small and modular so that every design decision is visible.

### Why Associative Arrays Instead of JSON/SQLite?

Bash associative arrays keep the tool dependency-free. Using `jq` for JSON manipulation or `sqlite3` for storage would add external dependencies. The trade-off is that the data model is implicit (arrays must be declared and populated in the right order) rather than schema-enforced. For 109 controls, the simplicity is worth it.

---

## Key Files Reference

Quick map of where to find things:

- `src/cisaudit.sh` - CLI entry point, argument parsing, orchestration
- `src/lib/constants.sh` - All constants (version, colors, status codes, section names)
- `src/lib/registry.sh` - `register_control()` and `record_result()` functions
- `src/lib/engine.sh` - Score computation logic
- `src/lib/utils.sh` - System inspection helpers (`get_sysctl`, `read_file`, `file_exists`)
- `src/lib/baseline.sh` - Saving, loading, and comparing baselines
- `src/controls/registry_data.sh` - All 109 control definitions and the table of CIS numbers
- `src/checks/00_shared.sh` - Unreadable file, kernel module, and file permission helpers used by several sections
- `src/checks/01_initial_setup.sh` - Filesystem and bootloader checks
- `src/checks/03_network.sh` - Network parameter and firewall checks
- `src/lib/report_terminal.sh` - ASCII art terminal report
- `src/lib/report_html.sh` - Standalone HTML report with CSS
- `tests/test_helpers.sh` - Assertions, temporary test roots, and command stand-ins
- `tests/test_remediation.sh` - Applies the printed fixes and runs their checks again

---

## Next Steps

Now that you understand the architecture:
1. Read [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) for a code walkthrough of each module
2. Try running `cisaudit -t testdata/fixtures -f json | python3 -m json.tool` and trace the output back through the code
