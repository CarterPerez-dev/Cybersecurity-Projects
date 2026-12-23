<!-- © AngelaMos | 2026 | 03-IMPLEMENTATION.md -->

# Implementation Guide

This document walks through the actual code. We will trace how controls are registered, how check functions inspect the system, how scores are computed, and how reports are generated. Code snippets come directly from the project source files.

---

## File Structure Walkthrough

```
src/
├── cisaudit.sh              # Entry point and CLI orchestration
├── lib/
│   ├── constants.sh         # All constants and color codes
│   ├── utils.sh             # System inspection helpers
│   ├── registry.sh          # Control registration and result storage
│   ├── engine.sh            # Score aggregation
│   ├── report_terminal.sh   # Terminal output with progress bars
│   ├── report_json.sh       # Machine-readable JSON
│   ├── report_html.sh       # Standalone HTML with embedded CSS
│   └── baseline.sh          # Save/load/diff baselines
├── controls/
│   └── registry_data.sh     # 109 control definitions and their CIS numbers
└── checks/
    ├── 00_shared.sh         # Helpers used by more than one section
    ├── 01_initial_setup.sh  # 20 checks for Section 1
    ├── 02_services.sh       # 18 checks for Section 2
    ├── 03_network.sh        # 20 checks for Section 3
    ├── 04_logging.sh        # 18 checks for Section 4
    ├── 05_access.sh         # 18 checks for Section 5 (cron, SSH)
    ├── 05_access_password.sh # 5 checks for Section 5 (passwords, PAM)
    └── 06_maintenance.sh    # 10 checks for Section 6
```

---

## Building the Control Registry

### The register_control Function

Every control starts as a call to `register_control` in `registry_data.sh`. The function in `registry.sh` stores control metadata into associative arrays and derives the check function name from the control ID:

```bash
register_control() {
    local id="$1"
    local section="$2"
    local title="$3"
    local level="$4"
    local scored="$5"
    local description="$6"
    local remediation="$7"

    CTRL_TITLE["$id"]="$title"
    CTRL_SECTION["$id"]="$section"
    CTRL_LEVEL["$id"]="$level"
    CTRL_SCORED["$id"]="$scored"
    CTRL_DESCRIPTION["$id"]="$description"
    CTRL_REMEDIATION["$id"]="$remediation"

    local fn_name="check_${id//\./_}"
    CTRL_CHECK_FN["$id"]="$fn_name"
    REGISTERED_IDS+=("$id")
}
```

The expression `${id//\./_}` replaces every dot with an underscore. Control ID `"1.1.1"` becomes function name `"check_1_1_1"`. Control ID `"5.2.14"` becomes `"check_5_2_14"`. This naming convention is enforced by the registration system, not by documentation. If a check function does not exist, the engine skips it with evidence explaining why.

### A Registration Call

In `registry_data.sh`, each control definition looks like this:

```bash
register_control "1.2.1" \
    "Initial Setup" \
    "Ensure /tmp is a separate partition" \
    "1" \
    "yes" \
    "The /tmp directory is a world-writable location used for temporary file storage..." \
    "echo 'tmpfs /tmp tmpfs defaults,rw,nosuid,nodev,noexec,relatime 0 0' >> /etc/fstab && mount /tmp"
```

The seven positional arguments are: ID, section, title, level, scored, description, remediation. The description is stored but not displayed in terminal reports (only in JSON and HTML). The remediation string is shown to the user when a control fails, so they know exactly what command to run.

People paste that command into a root shell, so it has to be right. It must make the control pass, and it must not lock the administrator out or keep the machine from booting. The fix for 1.1.8, for example, changes nothing on a machine that needs vfat to mount its EFI partition.

A mount option or kernel parameter also has to go into its config file, or it is gone after the next boot. For kernel parameters, the name of that file matters. systemd reads the files in `/etc/sysctl.d` in the order of their names, and the last value wins. Debian 12 links `/etc/sysctl.conf` there as `99-sysctl.conf`, so the fixes write to `zz-cisaudit.conf`.

When a fix needs a decision, such as which account may log in over SSH, it contains `CHANGE_ME` and stops before it changes anything:

```bash
ADMIN=CHANGE_ME; id "$ADMIN" && sed -i "1i AllowUsers $ADMIN" /etc/ssh/sshd_config && sshd -t && systemctl reload ssh
```

Pasted without an edit, `id` finds no such user, and nothing after `&&` runs.

### The CIS Number

The control IDs are this project's own. `CTRL_CIS_ID`, a table at the top of `registry_data.sh`, gives the number of the matching recommendation in the CIS benchmark, or `none`:

```bash
CTRL_CIS_ID=(
    [1.1.1]="1.1.1.1"
    # ...
    [1.1.8]="none"
    [1.2.1]="1.1.2.1.1"
    # ...
)
```

The reports and `--list-controls` read this table. It is separate from the `register_control` calls because the numbers can change with the version of the benchmark, while the controls stay the same.

### The record_result Function

After a check function inspects the system, it records its finding:

```bash
record_result() {
    local id="$1"
    local status="$2"
    local evidence="$3"

    RESULT_STATUS["$id"]="$status"
    RESULT_EVIDENCE["$id"]="$evidence"
    RESULT_ORDER+=("$id")

    case "$status" in
        "$STATUS_PASS") ((TOTAL_PASS++)) || true ;;
        "$STATUS_FAIL") ((TOTAL_FAIL++)) || true ;;
        "$STATUS_WARN") ((TOTAL_WARN++)) || true ;;
        "$STATUS_SKIP") ((TOTAL_SKIP++)) || true ;;
    esac
}
```

The `|| true` after the increment is necessary because `((TOTAL_PASS++))` returns exit code 1 when TOTAL_PASS was 0 (because `0` is falsy in arithmetic context), and `set -e` would terminate the script. This is a common Bash gotcha that silently kills scripts using strict mode.

---

## Writing Check Functions

### Pattern 1: Shared Helper with Per-Control Wrappers

Many controls follow an identical check pattern with different parameters. Instead of duplicating logic, a private helper function does the work and thin wrappers call it. A helper that more than one section needs lives in `00_shared.sh`.

The filesystem module checks in Section 1 and the protocol module checks in Section 3 follow this pattern. The helper `_check_module_disabled` handles the full logic:

```bash
_check_module_disabled() {
    local id="$1"
    local module="$2"

    local status="$STATUS_PASS"
    local evidence=""
    local config

    if grep -qs "^${module} " "${SYSROOT}/proc/modules"; then
        status="$STATUS_FAIL"
        evidence="${module} module is currently loaded"
    elif config=$(_modprobe_config_disabling "$module"); then
        evidence="${module} disabled via ${config}"
    else
        _require_readable "$id" "/etc/modprobe.d/*.conf" || return 0
        status="$STATUS_FAIL"
        evidence="No modprobe config found disabling ${module}"
    fi

    record_result "$id" "$status" "$evidence"
}
```

The order matters. modprobe settings do nothing about a module that is already loaded, so a module listed in `/proc/modules` fails before any configuration is read. Reading that file instead of running `lsmod` also means that a test root can contain a `proc/modules` of its own.

The last branch concludes something from text that is not there, and a file that cannot be read has no text either. `_require_readable` records SKIP in that case:

```bash
_require_readable() {
    local id="$1"
    local path
    shift

    path=$(unreadable_path "$@") || return 0
    record_result "$id" "$STATUS_SKIP" "${path} is not readable (run as root)"
    return 1
}
```

`unreadable_path` in `utils.sh` expands the patterns below `SYSROOT` and prints the first file or directory that keeps the current user out. The first two branches do not need this. A module that is loaded, or a directive that was found, is proof enough whatever the other files say.

`_modprobe_config_disabling` prints the file that disables a module, or returns 1. It accepts a directive only as a whole line:

```bash
local directive="^\s*(install\s+${module}\s+(/usr)?/bin/(true|false)|blacklist\s+${module})\s*(#.*)?$"
```

A looser pattern would accept `# blacklist vfat` in a comment, or read `blacklist hfsplus` as a line about `hfs`.

Each control wraps the helper in a one-liner:

```bash
check_1_1_1() { _check_module_disabled "1.1.1" "cramfs"; }
check_1_1_2() { _check_module_disabled "1.1.2" "freevxfs"; }
check_1_1_3() { _check_module_disabled "1.1.3" "jffs2"; }
```

The same pattern appears throughout the codebase. SSH checks use `_check_ssh_value`, `_check_ssh_range`, and `_check_ssh_no_weak`. Password policy checks use `_check_login_defs_value`. File permission checks use `_check_file_permissions`. Checks of network parameters that exist once per interface use `_check_conf_values_are_zero`.

### Pattern 2: Standalone Complex Check

Some controls have unique logic that does not generalize. The MTA local-only check (`check_2_2_15`) looks at the open ports first and then at the configuration of each mail transfer agent it knows:

```bash
check_2_2_15() {
    local id="2.2.15"
    local status="$STATUS_PASS"
    local evidence=""

    local listeners
    local listeners_known="true"
    listeners=$(external_listeners) || listeners_known="false"

    if grep -qx "tcp 25" <<< "$listeners"; then
        status="$STATUS_FAIL"
        evidence="MTA is listening on non-loopback interface on port 25"
        record_result "$id" "$status" "$evidence"
        return
    fi
    # ... continues with Postfix, Exim, Sendmail checks ...
}
```

`external_listeners` in `utils.sh` runs `ss` and prints one `protocol port` line, such as `tcp 25`, for every socket that other hosts can reach. Sockets on a loopback address are left out. The firewall coverage check (`check_3_3_5`) uses the same list.

If port 25 is not open to other hosts, the function reads Postfix's `inet_interfaces` setting, then Exim's `dc_local_interfaces`. `_only_loopback` accepts an address list only when every entry is a loopback address. An empty Exim list fails, because Exim then listens on every interface. The layered approach handles different MTA configurations without hardcoding assumptions about which MTA is installed.

If neither configuration exists, the verdict depends on what the function could see. `external_listeners` fails when `ss` is missing, and an empty list then means "unknown", not "nothing is listening". That is what `listeners_known` remembers: with a list, the control passes because port 25 is not reachable. Without one, a `sendmail` program leads to WARN, and a live system without any sign of a mail server to SKIP.

### Pattern 3: Audit Rule Verification

The `_check_audit_rules` function in `04_logging.sh` takes a list of system calls and paths and verifies that the audit rules cover each one:

```bash
_check_audit_rules() {
    local id="$1"
    local description="$2"
    shift 2

    local status="$STATUS_PASS"
    local evidence=""
    local missing=()
    local targets target
    targets=$(_audited_targets)

    for target in "$@"; do
        grep -qxF "${target%/}" <<< "$targets" || missing+=("$target")
    done

    if [[ ${#missing[@]} -gt 0 ]]; then
        _require_readable "$id" "/etc/audit/rules.d/*.rules" "/etc/audit/audit.rules" || return 0
        status="$STATUS_FAIL"
        evidence="Missing audit rules for: ${missing[*]}"
    else
        evidence="${description} audit rules are configured"
    fi

    record_result "$id" "$status" "$evidence"
}
```

Callers pass variable-length lists:

```bash
check_4_1_5() {
    _check_audit_rules "4.1.5" "Time change" \
        "adjtimex" "settimeofday" "clock_settime" "/etc/localtime"
}
```

If any of them is not covered, the control fails with evidence listing exactly which ones are missing. This gives the user actionable information about what audit rules to add.

`_audited_targets` supplies the list to compare against. Searching the rule files for a word like `mount` is not enough: it also appears in comments, in paths, and in rules that turn logging off. The function takes the rules apart instead and prints one target per line:

- `-w /etc/passwd -p wa` watches a path, so it prints `/etc/passwd`
- `-a always,exit ... -S chmod,fchmod` prints `chmod` and `fchmod`
- `-F path=`, `-F dir=`, and `-F exit=-` filters print their value, so `-F exit=-EACCES` prints `EACCES`
- Comments and `never` rules print nothing

`grep -qxF` compares whole lines, so a rule for `fchmod` does not count as a rule for `chmod`.

---

## The SYSROOT Abstraction

### How It Works

The `SYSROOT` variable defaults to `"/"`. When running in test mode (`-t testdata/fixtures`), it is set to the fixture directory path. Every system inspection function prepends `SYSROOT` to file paths:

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
```

The `get_sysctl` function is where this gets interesting. Sysctl values are normally read with `sysctl -n net.ipv4.ip_forward`, but that requires a running kernel. In test mode, the function translates the dotted sysctl parameter name into a `/proc/sys/` path:

```bash
get_sysctl() {
    local param="$1"
    local proc_path="${SYSROOT}/proc/sys/${param//\.//}"
    if [[ -r "$proc_path" ]]; then
        cat "$proc_path"
        return 0
    fi

    if run_cmd sysctl -n "$param"; then
        return 0
    fi

    return 1
}
```

The expression `${param//\.//}` replaces dots with slashes. So `net.ipv4.ip_forward` becomes `net/ipv4/ip_forward`, and the full path becomes `testdata/fixtures/proc/sys/net/ipv4/ip_forward`. That file contains `0` (the expected secure value).

The `run_cmd` function explicitly blocks command execution in test mode:

```bash
run_cmd() {
    if [[ "$SYSROOT" != "/" ]]; then
        return 1
    fi
    "$@" 2>/dev/null
}
```

When `SYSROOT` is not `/`, `run_cmd` always returns failure, because these commands describe the machine they run on and not the directory being audited. Each check decides what to do then. Some read a file instead: `service_is_enabled` looks for the unit's link in `multi-user.target.wants`, and the default firewall policies come from `/etc/iptables/rules.v4`. Checks that have no such file, for example file permissions and firewall coverage, record SKIP.

---

## Score Computation

The `compute_scores` function in `engine.sh` aggregates results per section and per level:

```bash
compute_scores() {
    local section
    for section in "${SECTION_ORDER[@]}"; do
        SECTION_PASS["$section"]=0
        SECTION_FAIL["$section"]=0
        SECTION_WARN["$section"]=0
        SECTION_SKIP["$section"]=0
    done

    local id
    for id in "${RESULT_ORDER[@]}"; do
        section="${CTRL_SECTION[$id]}"
        case "${RESULT_STATUS[$id]}" in
            "$STATUS_PASS") ((SECTION_PASS["$section"]++)) || true ;;
            "$STATUS_FAIL") ((SECTION_FAIL["$section"]++)) || true ;;
            "$STATUS_WARN") ((SECTION_WARN["$section"]++)) || true ;;
            "$STATUS_SKIP") ((SECTION_SKIP["$section"]++)) || true ;;
        esac
    done

    for section in "${SECTION_ORDER[@]}"; do
        SCORE_BY_SECTION["$section"]=$(get_controls_for_section "$section" | _score)
    done

    SCORE_LEVEL1=$(get_controls_for_level 1 | _score)
    SCORE_LEVEL2=$(get_controls_for_level 2 | _score)
    # ...
}
```

The counters include every result. The scores come from `_score`, which reads control IDs from its input and prints one percentage. A section, a level, and the whole audit only differ in the list they send:

```bash
_score() {
    local pass=0
    local fail=0
    local id

    while read -r id; do
        [[ "${CTRL_SCORED[$id]}" == "yes" ]] || continue
        case "${RESULT_STATUS[$id]:-}" in
            "$STATUS_PASS") ((pass++)) || true ;;
            "$STATUS_FAIL") ((fail++)) || true ;;
        esac
    done

    if (( pass + fail > 0 )); then
        awk "BEGIN { printf \"%.1f\", $pass / ($pass + $fail) * 100 }"
    else
        echo "N/A"
    fi
}
```

An unscored control never reaches the counters, so its result is reported but does not move the score. WARN and SKIP do not move it either. A control that was skipped (because it requires a live system) says nothing about the host and should not penalize it. A list without a single PASS or FAIL has no score, which the reports show as `N/A` (`null` in JSON).

The `awk` call for percentage calculation avoids Bash's limitation of integer-only arithmetic.

---

## Report Generation

### Terminal Report

The terminal reporter in `report_terminal.sh` produces a structured ASCII output with colored sections. The main function chains four rendering steps:

```bash
emit_terminal_report() {
    _print_banner
    _print_summary_cards
    _print_section_table
    _print_detail_results
    _print_footer
}
```

The progress bar function `_progress_bar` renders a 20-character wide bar using block characters:

```bash
_progress_bar() {
    local percentage="$1"
    local width=20
    local filled
    local empty

    if [[ "$percentage" == "N/A" ]]; then
        printf '%s' "░░░░░░░░░░░░░░░░░░░░"
        return
    fi

    filled=$(awk "BEGIN { printf \"%d\", ($percentage / 100) * $width + 0.5 }")
    empty=$((width - filled))

    local bar=""
    local i
    for (( i = 0; i < filled; i++ )); do
        bar+="█"
    done
    for (( i = 0; i < empty; i++ )); do
        bar+="░"
    done
    printf '%s' "$bar"
}
```

The detail results section shows the evidence for everything that did not pass, and the fix for controls that failed:

```bash
local evidence
evidence=$(printable "${RESULT_EVIDENCE[$id]:-}")
local remediation="${CTRL_REMEDIATION[$id]:-}"

if [[ "$status" != "$STATUS_PASS" && -n "$evidence" ]]; then
    printf '  %b             Evidence: %s%b\n' "$DIM" "$evidence" "$RESET"
fi
if [[ "$status" == "$STATUS_FAIL" && -n "$remediation" ]]; then
    printf '  %b             Fix: %s%b\n' "$YELLOW" "$remediation" "$RESET"
fi
```

Evidence quotes values from the audited system, and a terminal acts on escape sequences no matter who wrote them. A `LogLevel` in a scanned `sshd_config` could change the window title or hide part of the report. `printable` in `utils.sh` replaces every control character with `?`:

```bash
printable() {
    local LC_ALL=C
    local text="$1"

    is_utf8 "$text" || text="${text//[^[:ascii:]]/?}"
    text="${text//$UTF8_C1_CONTROLS/?}"
    printf '%s' "${text//[[:cntrl:]]/?}"
}
```

- `[[:cntrl:]]` matches the control characters in ASCII, such as the ESC byte. There are 32 more from U+0080 to U+009F, and some terminals read U+009B as the start of an escape sequence. `UTF8_C1_CONTROLS` in `constants.sh` is the byte pattern for them.
- All other characters stay. The accounts `müller` and `möller` have to remain two names in the report.
- In text that is not valid UTF-8, a byte outside ASCII could be anything, so each of them is replaced.

### JSON Report

The JSON reporter in `report_json.sh` uses `printf` to build valid JSON without `jq`. A JSON string must escape the backslash, the double quote, and all 32 control characters below the space, and the file must be valid UTF-8. Evidence can hold any byte that a config file can hold, so `json_escape` takes care of all of it:

```bash
json_escape() {
    local LC_ALL=C
    local s="$1"
    local code character

    is_utf8 "$s" || s="${s//[^[:ascii:]]/$'\xef\xbf\xbd'}"

    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//$'\n'/\\n}"
    s="${s//$'\t'/\\t}"
    s="${s//$'\r'/\\r}"

    if [[ "$s" == *[[:cntrl:]]* ]]; then
        for code in {1..31}; do
            printf -v code '%02x' "$code"
            printf -v character '%b' "\\x${code}"
            s="${s//"$character"/\\u00${code}}"
        done
    fi

    printf '%s' "$s"
}
```

- The backslash comes first. Escaped later, it would double the backslashes that the other replacements add.
- Newline, tab, and carriage return get their short form, such as `\n`. The loop writes the other control characters as `\u00XX`, so an ESC byte becomes `\u001b`. A NUL byte cannot occur, because Bash variables do not store it.
- When the text is not valid UTF-8, each byte outside ASCII becomes U+FFFD, the replacement character. `is_utf8` in `utils.sh` lets `iconv` decide whether it is valid. It converts to UTF-16, because from UTF-8 to UTF-8 `iconv` also lets code points through that do not exist.

In JSON the value stays as it was in the file, unlike in the other two reports. A parser turns `\u001b` back into the ESC byte, and an investigator can see what was really there.

The report includes metadata (version, benchmark, timestamp, hostname, OS), a summary object, an array of section scores, and an array of all control results. Each control result includes the ID (`id`) and the CIS number (`cis_id`, or `null`), section, title, description, level, scored status, result status, evidence, and remediation. This makes the JSON output usable for ingestion into SIEMs, dashboards, or compliance platforms.

### HTML Report

The HTML reporter in `report_html.sh` generates a standalone HTML document with embedded CSS. The entire report is a single self-contained file with no external dependencies, which means it can be emailed, archived, or viewed offline.

The CSS uses a dark color scheme with CSS custom properties for theme colors. Each control is a `<details>` block with the description, which explains why the setting matters, followed by the evidence and the fix. Failed controls are rendered with `<details open>` so they are expanded by default, while passing controls are collapsed. The report includes responsive breakpoints for mobile viewing and a print stylesheet that switches to a light theme.

---

## Baseline Comparison

The baseline module in `baseline.sh` lets users save a JSON snapshot and compare future runs against it.

Saving is straightforward: it calls `emit_json_report` and writes the output to a file. A directory that does not exist yet is created.

Loading and diffing uses pure Bash regex matching to extract control IDs and statuses from the JSON without requiring `jq`:

```bash
load_baseline() {
    local file="$1"
    local id_pattern='"id":[[:space:]]*"([0-9.]+)"'
    local status_pattern='"status":[[:space:]]*"(PASS|FAIL|WARN|SKIP)"'
    local current_id=""
    local line

    [[ -f "$file" && -r "$file" ]] \
        || fail "Baseline '${file}' does not exist or cannot be read" "$EXIT_USAGE"

    BASELINE_STATUS=()
    while IFS= read -r line || [[ -n "$line" ]]; do
        if [[ "$line" =~ $id_pattern ]]; then
            current_id="${BASH_REMATCH[1]}"
        fi
        if [[ -n "$current_id" && "$line" =~ $status_pattern ]]; then
            BASELINE_STATUS["$current_id"]="${BASH_REMATCH[1]}"
            current_id=""
        fi
    done < <(tr ',' '\n' < "$file")

    (( ${#BASELINE_STATUS[@]} > 0 )) \
        || fail "Baseline '${file}' holds no control results" "$EXIT_USAGE"
}
```

- `tr` puts every key on a line of its own, so JSON that another tool wrote on a single line works too.
- `|| [[ -n "$line" ]]` keeps the last line when the file does not end with a newline.
- The patterns only accept what cisaudit writes. The text is printed again in the comparison, and a baseline may come from somewhere else.
- A missing file, and one without any results, ends the program with exit code 2. A comparison with nothing would list every control as new and count no regressions. A scheduled job would take that for good news.

`main` loads the baseline before the audit, so that a typing error in the file name shows up at once. It compares after the report and saves last, which is why `-b` and `-s` can name the same file.

`diff_baseline` puts every control into exactly one group:

| Group | Meaning |
|-------|---------|
| regressed | The status got worse: PASS to WARN, PASS to FAIL, or WARN to FAIL |
| improved | The same steps in the other direction |
| unchanged | The same status in both |
| changed | From or to SKIP. The check could not run on one side, so nothing is known about better or worse |
| new | Not in the baseline |
| removed | In the baseline, but no longer a control |
| not run | Left out of this run by `-l` or `-c` |

Regressions are highlighted in red and generate a warning. The comparison goes to stdout after a terminal report. When a JSON or HTML report is on stdout, it goes to stderr, so that the report stays valid.

---

## The Test Framework

### Test Runner

The test runner in `test_runner.sh` sources all project modules, then discovers test files by globbing `test_*.sh` (excluding `test_helpers.sh` and `test_runner.sh`). For each file, it sources it, discovers functions matching `^test_`, calls each one, cleans up after it, and then unsets them to prevent collisions with the next file:

```bash
run_test_file() {
    local test_file="$1"
    source "$test_file"

    local test_fns
    test_fns=$(declare -F | awk '{print $3}' | grep '^test_')

    local fn
    for fn in $test_fns; do
        echo "  Running: ${fn}"
        "$fn"
        cleanup_test
    done

    for fn in $test_fns; do
        unset -f "$fn"
    done
}
```

### Assertion Helpers

The `setup_test` function resets all result state and sets `SYSROOT` to a fixture directory:

```bash
setup_test() {
    local fixtures_dir="$1"
    reset_results
    SYSROOT="$fixtures_dir"
    DETECTED_ID="debian"
    DETECTED_VERSION="12"
}
```

`assert_status` compares the recorded result status for a control ID against the expected value:

```bash
assert_status() {
    local id="$1" expected="$2"
    local actual="${RESULT_STATUS[$id]:-UNSET}"
    ((TEST_TOTAL++)) || true
    if [[ "$actual" == "$expected" ]]; then
        ((TEST_PASS++)) || true
    else
        ((TEST_FAIL++)) || true
        echo "  FAIL: ${CURRENT_TEST} — ${id}: expected ${expected}, got ${actual}" >&2
    fi
}
```

`assert_evidence_contains` verifies that the evidence string contains an expected substring. This is more robust than exact matching because evidence strings often include variable details like file paths or numeric values.

### Temporary Test Roots

Most checks have more cases than two fixtures can hold. `setup_test_root` copies the passing fixture to a temporary directory, `write_root_file` writes one file into the copy, and `assert_control` runs a check and asserts its status and evidence:

```bash
test_loaded_filesystem_module_fails_despite_modprobe_config() {
    CURRENT_TEST="test_loaded_filesystem_module_fails_despite_modprobe_config"
    setup_test_root
    write_root_file "/proc/modules" "vfat 24576 1 - Live 0x0000000000000000\nfat 102400 1 vfat, Live 0x0000000000000000"
    assert_control "1.1.8" "FAIL" "vfat module is currently loaded"
    assert_control "1.1.1" "PASS"
}
```

### Stand-ins for Live Commands

A check that runs commands is tested with `SYSROOT="/"` and stand-ins that come first on `PATH`:

```bash
stub_output ss -tulnH "tcp   LISTEN 0      128    0.0.0.0:22    0.0.0.0:*"
stub_command iptables "exit 4"
assert_control "3.3.5" "SKIP" "iptables"
```

`stub_output` prints saved output, but only for the arguments it was saved for. A test therefore also fails when the command line changes, for example when `ss -tulnH` loses the `u` that makes it list UDP sockets. `cleanup_test` removes the stand-ins and the temporary root.

---

## Adding a New Control

A new control needs a definition, a check function, and tests.

**Step 1: Register the control** in `controls/registry_data.sh`. Add its CIS number, or `none`, to the table `CTRL_CIS_ID` and the definition to the section it belongs to:

```bash
    [1.6.1]="1.3.1.1"
```

```bash
register_control "1.6.1" \
    "Initial Setup" \
    "Ensure SELinux or AppArmor is installed" \
    "1" \
    "yes" \
    "Mandatory access control frameworks restrict process capabilities beyond DAC permissions" \
    "apt-get install apparmor apparmor-utils"
```

**Step 2: Write the check function** in the appropriate `checks/0X_section.sh` file:

```bash
check_1_6_1() {
    local id="1.6.1"
    local status="$STATUS_PASS"
    local evidence=""

    if package_is_installed "apparmor"; then
        evidence="AppArmor is installed"
    elif package_is_installed "selinux-basics"; then
        evidence="SELinux is installed"
    elif file_exists "/usr/sbin/apparmor_parser"; then
        evidence="AppArmor binary found"
    else
        _require_readable "$id" "/usr/sbin/apparmor_parser" || return 0
        status="$STATUS_FAIL"
        evidence="Neither AppArmor nor SELinux is installed"
    fi

    record_result "$id" "$status" "$evidence"
}
```

`_require_readable` comes before the verdict that relies on something not being there. Give it every file that the check reads or looks for.

**Step 3: Add tests** in the appropriate `tests/test_0X_section.sh` file, at least one for each verdict:

```bash
test_1_6_1_pass() {
    CURRENT_TEST="test_1_6_1_pass"
    setup_test_root
    write_root_file "/usr/sbin/apparmor_parser" ""
    assert_control "1.6.1" "PASS" "AppArmor binary found"
}

test_1_6_1_fail() {
    CURRENT_TEST="test_1_6_1_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    assert_control "1.6.1" "FAIL" "Neither AppArmor nor SELinux"
}
```

**Step 4: Prove the fix.** `test_remediation.sh` applies the fix of every control on its own. For a fix that installs a package, it has to know which file the package brings, so add a line to `PACKAGE_FILES`:

```
1.6.1|apparmor|wanted|/usr/sbin/apparmor_parser
```

If a directory tree cannot reproduce the failing state, add the ID to `NOT_REPRODUCIBLE` and try the fix in a virtual machine or container.

The engine, reporters, and baseline module pick up the new control automatically. `test_registry.sh` fails until the control counts in `README.md`, `DEMO.md`, and `learn/` match the registry again.

---

## Common Implementation Pitfalls

### Pitfall 1: Arithmetic Increment Under set -e

**Symptom:** Script exits silently when incrementing a counter that is currently 0.

**Cause:**

```bash
((count++))
```

When `count` is 0, `((count++))` evaluates to 0 (the pre-increment value), which is falsy in Bash arithmetic. Under `set -e`, this non-zero exit code terminates the script.

**Fix:**

```bash
((count++)) || true
```

The `|| true` swallows the false exit code. This pattern appears throughout the codebase wherever a counter is incremented.

### Pitfall 2: Grep Failure Under set -e

**Symptom:** Script exits when grep finds no matches.

**Cause:** `grep` returns exit code 1 when it finds no matches. Under `set -e`, this is treated as a fatal error.

**Fix:**

```bash
local result
result=$(grep "pattern" "$file") || true
```

The `|| true` ensures the script continues when grep finds nothing. The variable `result` will be empty, and the check function should handle that case.

### Pitfall 3: Empty Arrays Under set -u

**Symptom:** The script stops with `files[@]: unbound variable` on an older system, although the array is declared.

**Cause:**

```bash
local files=()
awk '...' "${files[@]}"
```

Before Bash 4.4, `set -u` treats an array without elements like a variable that was never set.

**Fix:**

```bash
(( ${#files[@]} > 0 )) || return 0
awk '...' "${files[@]}"
```

The length is safe to read in every version. `_audited_targets` tests it this way before it passes the list of rule files to `awk`.

### Pitfall 4: grep -q at the End of a Pipe

**Symptom:** A check sometimes reports that text is missing although it is there.

**Cause:**

```bash
set -o pipefail
if lsmod | grep -q "^vfat "; then
```

`grep -q` exits at the first match. If the command before it is still writing, that command is killed by SIGPIPE and returns 141. With `pipefail`, the whole pipe then counts as failed, even though `grep` found the text.

**Fix:**

```bash
modules=$(lsmod)
if grep -q "^vfat " <<< "$modules"; then
```

Save the output first and search the variable, or let `grep` read the file itself, as `_check_module_disabled` does with `/proc/modules`.

### Pitfall 5: Arithmetic on Values from the System

**Symptom:** A value in a scanned config file runs a command.

**Cause:**

```bash
if (( max_auth_tries > 4 )); then
```

Bash treats the text in the variable as an expression. If the file says `MaxAuthTries a[$(id)]`, the comparison runs `id`, and an audit usually runs as root.

**Fix:**

```bash
problem=$(range_error "$max_auth_tries" 0 4)
```

`range_error` in `utils.sh` accepts plain numbers only. It prints what is wrong with the value, or nothing if the value is in range, and the check puts that text into its evidence.

---

## Debugging Tips

### Control Returns Unexpected Status

1. Run the specific control in isolation against a fixture, in a Bash shell:
   ```bash
   source src/lib/constants.sh
   source src/lib/utils.sh
   source src/lib/registry.sh
   source src/controls/registry_data.sh
   source src/checks/00_shared.sh
   source src/checks/01_initial_setup.sh
   SYSROOT="testdata/fixtures" QUIET="true"
   check_1_1_1
   echo "${RESULT_STATUS[1.1.1]}: ${RESULT_EVIDENCE[1.1.1]}"
   ```
2. Check whether the fixture file exists and contains the expected content
3. Verify that the check function is looking at the right file path under `SYSROOT`

### JSON Report Is Invalid

1. Pipe through `python3 -m json.tool` to see where the parser fails
2. If it fails before the first `{`, something else printed to stdout. Only the report belongs there. Log messages go to stderr, and a command that a check runs only for its exit code needs a quiet option, such as `systemctl is-enabled --quiet`
3. If it fails inside a value, check whether that value went through `json_escape` in `emit_json_report`

### Tests Pass Locally But Fail in CI

1. Check the Bash version: `bash --version`. cisaudit supports Bash 4.2 and newer, and older versions differ in details such as empty arrays (Pitfall 3)
2. Verify that the working directory is set correctly. `SCRIPT_DIR` and `PROJECT_DIR` in the test runner depend on `${BASH_SOURCE[0]}`
3. Ensure that fixture files have the correct line endings (LF, not CRLF)

---

## Next Steps

You have seen how the code works. Now:

1. **Try the challenges** - [04-CHALLENGES.md](./04-CHALLENGES.md) has extension ideas ranging from new output formats to multi-distro support
2. **Modify a check** - Pick a control, change the expected value in a fixture, and verify the check fails as expected
3. **Add a control** - Follow the four steps above to add a control from the CIS benchmark that is not yet implemented
