#!/usr/bin/env bash
# ©AngelaMos | 2026
# cisaudit.sh
#
# Main entry point for the CIS benchmark compliance auditor
#
# Sources all library modules and check files, parses CLI arguments
# (level filtering, output format, categories, baseline compare/save,
# test-root override, threshold), then dispatches through run_checks
# to execute registered controls, compute_scores for scoring, and
# generate_report for terminal/JSON/HTML output. A baseline is read
# before the audit and compared before the new one is saved, so -b and
# -s may name the same file. Supports --list-controls for a dry-run
# control inventory. Exits 1 when the overall score falls below
# --threshold and 2 when an option or its value is not valid. The Bash
# version check has to stay above the first declare -g, where versions
# before 4.2 stop, and may only use what Bash 3 can parse.
#
# Connects to:
#   lib/constants.sh         - version, exit codes, ANSI colors, section names
#   lib/utils.sh             - logging, progress, environment detection helpers
#   lib/registry.sh          - control registration and result tracking
#   lib/engine.sh            - score computation (overall, per-section, per-level)
#   lib/report_terminal.sh   - ANSI terminal report renderer
#   lib/report_json.sh       - JSON report emitter
#   lib/report_html.sh       - standalone HTML report generator
#   lib/baseline.sh          - baseline save/load/diff
#   controls/registry_data.sh - control definitions and their CIS numbers
#   checks/*.sh              - per-section check implementations

set -euo pipefail

MIN_BASH_VERSION="4.2"
if (( BASH_VERSINFO[0] * 100 + BASH_VERSINFO[1] < ${MIN_BASH_VERSION%.*} * 100 + ${MIN_BASH_VERSION#*.} )); then
    echo "cisaudit needs Bash ${MIN_BASH_VERSION} or newer (found ${BASH_VERSION})" >&2
    exit 1
fi

SCRIPT_DIR="$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")"

declare -g QUIET="false"
declare -g OPT_LEVEL="all"
declare -g OPT_FORMAT="terminal"
declare -g OPT_OUTPUT=""
declare -g OPT_CATEGORIES="all"
declare -g OPT_BASELINE=""
declare -g OPT_SAVE_BASELINE=""
declare -g OPT_THRESHOLD=0
declare -g OPT_LIST_CONTROLS="false"

source "${SCRIPT_DIR}/lib/constants.sh"
source "${SCRIPT_DIR}/lib/utils.sh"
source "${SCRIPT_DIR}/lib/registry.sh"
source "${SCRIPT_DIR}/lib/engine.sh"

_source_if_exists() {
    local path="$1"
    if [[ -f "$path" ]]; then
        source "$path"
    fi
}

_source_if_exists "${SCRIPT_DIR}/lib/report_terminal.sh"
_source_if_exists "${SCRIPT_DIR}/lib/report_json.sh"
_source_if_exists "${SCRIPT_DIR}/lib/report_html.sh"
_source_if_exists "${SCRIPT_DIR}/lib/baseline.sh"
_source_if_exists "${SCRIPT_DIR}/controls/registry_data.sh"

for check_file in "${SCRIPT_DIR}"/checks/*.sh; do
    [[ -f "$check_file" ]] && source "$check_file"
done

print_version() {
    echo "cisaudit v${VERSION}"
}

print_help() {
    echo -e "${BOLD}cisaudit${RESET} — CIS Benchmark Compliance Auditor for Linux"
    echo ""
    echo -e "${BOLD}USAGE${RESET}"
    echo "    cisaudit [OPTIONS]"
    echo ""
    echo -e "${BOLD}OPTIONS${RESET}"
    echo "    -l, --level LEVEL        Benchmark level: 1, 2 (includes 1), or all (default: all)"
    echo "    -f, --format FORMAT      Output: terminal, json, html (default: terminal)"
    echo "    -o, --output FILE        Write report to file (default: stdout)"
    echo "    -c, --categories LIST    Categories to audit: 1,2,3,4,5,6 (default: all)"
    echo "    -b, --baseline FILE      Compare against a previous baseline JSON"
    echo "    -s, --save-baseline FILE Save results as a baseline JSON file"
    echo "    -t, --test-root DIR      Use DIR as system root (for testing)"
    echo "        --threshold PCT      Minimum pass % to exit 0 (default: 0)"
    echo "        --list-controls      List all registered controls and exit"
    echo "    -q, --quiet              Suppress progress output"
    echo "    -v, --version            Print version and exit"
    echo "    -h, --help               Print this help and exit"
    echo ""
    echo -e "${BOLD}EXAMPLES${RESET}"
    echo "    sudo cisaudit"
    echo "    sudo cisaudit -l 1 -f json -o report.json"
    echo "    sudo cisaudit -c 5 -f terminal"
    echo "    cisaudit -t testdata/fixtures -f json"
    echo "    cisaudit --list-controls"
    echo ""
    echo -e "${BOLD}BENCHMARK${RESET}"
    echo "    ${CIS_BENCHMARK}"
    echo "    The control IDs are cisaudit's own. Reports and --list-controls"
    echo "    show the number of the matching CIS recommendation next to them."
}

usage_error() {
    fail "$1 (use --help for usage)" "$EXIT_USAGE"
}

require_value() {
    [[ -n "${2:-}" ]] || usage_error "$1 needs a value"
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -l|--level)
                require_value "$@"
                OPT_LEVEL="$2"
                shift 2
                ;;
            -f|--format)
                require_value "$@"
                OPT_FORMAT="$2"
                shift 2
                ;;
            -o|--output)
                require_value "$@"
                OPT_OUTPUT="$2"
                shift 2
                ;;
            -c|--categories)
                require_value "$@"
                OPT_CATEGORIES="$2"
                shift 2
                ;;
            -b|--baseline)
                require_value "$@"
                OPT_BASELINE="$2"
                shift 2
                ;;
            -s|--save-baseline)
                require_value "$@"
                OPT_SAVE_BASELINE="$2"
                shift 2
                ;;
            -t|--test-root)
                require_value "$@"
                SYSROOT="$2"
                shift 2
                ;;
            --threshold)
                require_value "$@"
                OPT_THRESHOLD="${2%\%}"
                shift 2
                ;;
            --list-controls)
                OPT_LIST_CONTROLS="true"
                shift
                ;;
            -q|--quiet)
                QUIET="true"
                shift
                ;;
            -v|--version)
                print_version
                exit "$EXIT_OK"
                ;;
            -h|--help)
                print_help
                exit "$EXIT_OK"
                ;;
            *)
                usage_error "Unknown option: $1"
                ;;
        esac
    done
}

validate_args() {
    local section="[1-${#SECTION_ORDER[@]}]"

    [[ "$OPT_LEVEL" =~ ^(1|2|all)$ ]] \
        || usage_error "Unknown level '${OPT_LEVEL}': expected 1, 2, or all"
    [[ "$OPT_FORMAT" =~ ^(terminal|json|html)$ ]] \
        || usage_error "Unknown format '${OPT_FORMAT}': expected terminal, json, or html"
    [[ "$OPT_CATEGORIES" =~ ^(all|${section}(,${section})*)$ ]] \
        || usage_error "Unknown categories '${OPT_CATEGORIES}': expected section numbers such as 1,3,5"
    [[ "$OPT_THRESHOLD" =~ ^(100(\.0+)?|[0-9]{1,2}(\.[0-9]+)?)$ ]] \
        || usage_error "Invalid threshold '${OPT_THRESHOLD}': expected a percentage from 0 to 100"
    [[ -d "$SYSROOT" && -r "$SYSROOT" && -x "$SYSROOT" ]] \
        || usage_error "Test root '${SYSROOT}' is not a directory that can be read"

    if [[ "$SYSROOT" -ef "/" ]]; then
        SYSROOT="/"
    else
        SYSROOT="${SYSROOT%/}"
    fi
}

list_controls() {
    local id
    printf "${BOLD}%-10s %-10s %-8s %-8s %-50s${RESET}\n" "ID" "CIS" "Level" "Scored" "Title"
    printf "%-10s %-10s %-8s %-8s %-50s\n" "----------" "----------" "--------" "--------" "--------------------------------------------------"
    for id in "${REGISTERED_IDS[@]}"; do
        printf "%-10s %-10s %-8s %-8s %-50s\n" \
            "$id" \
            "${CTRL_CIS_ID[$id]:-none}" \
            "${CTRL_LEVEL[$id]}" \
            "${CTRL_SCORED[$id]}" \
            "${CTRL_TITLE[$id]}"
    done
    echo ""
    echo "Total: ${#REGISTERED_IDS[@]} controls"
}

should_run_check() {
    local id="$1"
    local level="${CTRL_LEVEL[$id]}"

    if [[ "$OPT_LEVEL" != "all" ]] && (( level > OPT_LEVEL )); then
        return 1
    fi

    if [[ "$OPT_CATEGORIES" != "all" ]]; then
        local section_num="${id%%.*}"
        if [[ ! ",$OPT_CATEGORIES," == *",$section_num,"* ]]; then
            return 1
        fi
    fi

    return 0
}

run_checks() {
    local total="${#REGISTERED_IDS[@]}"
    local count=0
    local id fn

    for id in "${REGISTERED_IDS[@]}"; do
        ((count++)) || true
        fn="${CTRL_CHECK_FN[$id]}"

        if ! should_run_check "$id"; then
            continue
        fi

        progress "${count}/${total}" "${CTRL_TITLE[$id]}"

        if declare -f "$fn" &>/dev/null; then
            "$fn" || true
        else
            record_result "$id" "$STATUS_SKIP" "Check function ${fn} not implemented"
        fi
    done

    clear_progress
}

generate_report() {
    local output=""

    case "$OPT_FORMAT" in
        terminal)
            if declare -f emit_terminal_report &>/dev/null; then
                output=$(emit_terminal_report)
            else
                fail "Terminal reporter not loaded"
            fi
            ;;
        json)
            if declare -f emit_json_report &>/dev/null; then
                output=$(emit_json_report)
            else
                fail "JSON reporter not loaded"
            fi
            ;;
        html)
            if declare -f emit_html_report &>/dev/null; then
                output=$(emit_html_report)
            else
                fail "HTML reporter not loaded"
            fi
            ;;
    esac

    if [[ -n "$OPT_OUTPUT" ]]; then
        echo "$output" > "$OPT_OUTPUT"
        info "Report written to ${OPT_OUTPUT}"
    else
        echo "$output"
    fi
}

compare_with_baseline() {
    if [[ "$OPT_FORMAT" == "terminal" || -n "$OPT_OUTPUT" ]]; then
        diff_baseline "$OPT_BASELINE"
    else
        diff_baseline "$OPT_BASELINE" >&2
    fi
}

below_threshold() {
    awk -v score="$SCORE_OVERALL" -v threshold="$OPT_THRESHOLD" \
        'BEGIN { exit !(score + 0 < threshold + 0) }'
}

main() {
    parse_args "$@"
    validate_args

    if [[ "$OPT_LIST_CONTROLS" == "true" ]]; then
        list_controls
        exit "$EXIT_OK"
    fi

    if [[ -n "$OPT_BASELINE" ]]; then
        load_baseline "$OPT_BASELINE"
    fi

    detect_os
    check_root

    info "cisaudit v${VERSION} — mapped to ${CIS_BENCHMARK}"
    info "Target: ${SYSROOT} | OS: ${DETECTED_ID} ${DETECTED_VERSION} | Level: ${OPT_LEVEL}"
    info "Controls: $(get_total_controls) registered"
    [[ "$QUIET" == "true" ]] || echo "" >&2

    run_checks
    compute_scores

    generate_report

    if [[ -n "$OPT_BASELINE" ]]; then
        compare_with_baseline
    fi

    if [[ -n "$OPT_SAVE_BASELINE" ]]; then
        save_baseline "$OPT_SAVE_BASELINE"
        info "Baseline saved to ${OPT_SAVE_BASELINE}"
    fi

    if below_threshold; then
        exit "$EXIT_FAIL"
    fi

    exit "$EXIT_OK"
}

main "$@"
