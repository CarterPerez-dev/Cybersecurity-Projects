#!/usr/bin/env bash
# ©AngelaMos | 2026
# baseline.sh
#
# Baseline persistence for audit snapshot comparison
#
# Enables saving current audit results as a JSON baseline via
# save_baseline (delegates to emit_json_report), reloading a prior
# baseline with load_baseline (regex-parses control IDs and statuses
# from the JSON without a JSON library), and diffing current results
# against the loaded baseline via diff_baseline. The diff counts each
# control once: improved, regressed, unchanged, changed (it became or
# stopped being SKIP, which says nothing about better or worse), new,
# removed, or not run (left out by --level or --categories). A file
# without any results ends the program, because comparing against
# nothing would look like a comparison without regressions.
#
# Connects to:
#   lib/report_json.sh - emit_json_report (called by save_baseline)
#   lib/registry.sh    - RESULT_ORDER, RESULT_STATUS, CTRL_TITLE
#   lib/utils.sh       - warn and fail
#   lib/constants.sh   - ANSI colors, EXIT_USAGE, STATUS_PASS/FAIL/WARN

declare -gA BASELINE_STATUS

save_baseline() {
    local file="$1"
    mkdir -p "$(dirname "$file")"
    emit_json_report > "$file"
}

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

_is_worse() {
    case "$1 to $2" in
        "$STATUS_PASS to $STATUS_WARN" | "$STATUS_PASS to $STATUS_FAIL" | "$STATUS_WARN to $STATUS_FAIL") return 0 ;;
        *) return 1 ;;
    esac
}

_print_difference() {
    local color="$1"
    local symbol="$2"
    local id="$3"
    local change="$4"

    printf '  %b%s%b %-10s %s %b(%s)%b\n' \
        "$color" "$symbol" "$RESET" "$id" "${CTRL_TITLE[$id]:-}" "$color" "$change" "$RESET"
}

diff_baseline() {
    local file="$1"
    local improved=0
    local regressed=0
    local unchanged=0
    local changed=0
    local new=0
    local removed=0
    local not_run=0
    local id before after

    echo ""
    printf '%bBaseline Comparison%b (vs %s)\n' "$BOLD" "$RESET" "$file"
    printf '%.0s─' {1..60}
    echo ""

    for id in "${RESULT_ORDER[@]}"; do
        before="${BASELINE_STATUS[$id]:-}"
        after="${RESULT_STATUS[$id]}"

        if [[ "$before" == "$after" ]]; then
            ((unchanged++)) || true
        elif [[ -z "$before" ]]; then
            ((new++)) || true
            _print_difference "$CYAN" "+" "$id" "new"
        elif _is_worse "$before" "$after"; then
            ((regressed++)) || true
            _print_difference "$RED" "-" "$id" "${before} → ${after}"
        elif _is_worse "$after" "$before"; then
            ((improved++)) || true
            _print_difference "$GREEN" "+" "$id" "${before} → ${after}"
        else
            ((changed++)) || true
            _print_difference "$YELLOW" "~" "$id" "${before} → ${after}"
        fi
    done

    for id in "${!BASELINE_STATUS[@]}"; do
        if [[ -z "${CTRL_TITLE[$id]:-}" ]]; then
            ((removed++)) || true
            _print_difference "$DIM" "x" "$id" "removed"
        elif [[ -z "${RESULT_STATUS[$id]:-}" ]]; then
            ((not_run++)) || true
        fi
    done

    echo ""
    echo -e "${BOLD}Summary:${RESET} ${GREEN}${improved} improved${RESET}, ${RED}${regressed} regressed${RESET}, ${unchanged} unchanged, ${changed} changed, ${new} new, ${removed} removed, ${not_run} not run"

    if (( regressed > 0 )); then
        warn "${regressed} regression(s) detected"
    fi
}
