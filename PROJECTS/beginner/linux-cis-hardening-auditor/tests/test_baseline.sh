#!/usr/bin/env bash
# ©AngelaMos | 2026
# test_baseline.sh
#
# Tests for baseline save, load, and diff operations
#
# Verifies the full baseline lifecycle: save_baseline produces a JSON
# file that load_baseline can parse back into BASELINE_STATUS with
# correct per-control statuses. diff_baseline has to put every control
# into exactly one counter, whatever its status was and has become, and
# has to tell a control that this run left out from one that no longer
# exists. A file that cannot serve as a baseline ends the program: a
# comparison against nothing would report no regressions.
#
# Connects to:
#   lib/baseline.sh    - save_baseline, load_baseline, diff_baseline,
#                         BASELINE_STATUS
#   lib/engine.sh      - compute_scores (required before save)
#   tests/test_helpers.sh - setup_test_root, write_root_file,
#                            assert_equals, assert_contains,
#                            assert_json_valid

_save_results() {
    reset_results
    while (( $# > 0 )); do
        record_result "$1" "$2" "evidence"
        shift 2
    done
    compute_scores
    save_baseline "${TEST_ROOT}/baseline.json"
}

_diff_results() {
    load_baseline "${TEST_ROOT}/baseline.json"
    reset_results
    while (( $# > 0 )); do
        record_result "$1" "$2" "evidence"
        shift 2
    done
    diff_baseline "${TEST_ROOT}/baseline.json" 2>&1
}

test_baseline_save_and_load() {
    CURRENT_TEST="test_baseline_save_and_load"
    setup_test_root
    _save_results 1.1.1 PASS 3.1.1 FAIL 5.2.11 WARN 6.1.1 SKIP
    assert_json_valid "${TEST_ROOT}/baseline.json"

    load_baseline "${TEST_ROOT}/baseline.json"
    assert_equals "1.1.1" "PASS" "${BASELINE_STATUS[1.1.1]:-}"
    assert_equals "3.1.1" "FAIL" "${BASELINE_STATUS[3.1.1]:-}"
    assert_equals "5.2.11" "WARN" "${BASELINE_STATUS[5.2.11]:-}"
    assert_equals "6.1.1" "SKIP" "${BASELINE_STATUS[6.1.1]:-}"
    assert_equals "number of controls" "4" "${#BASELINE_STATUS[@]}"
}

test_baseline_of_one_line_is_read_completely() {
    CURRENT_TEST="test_baseline_of_one_line_is_read_completely"
    setup_test_root
    _save_results 1.1.1 PASS 3.1.1 PASS 6.2.1 FAIL
    python3 -c 'import json, sys; json.dump(json.load(open(sys.argv[1])), open(sys.argv[2], "w"))' \
        "${TEST_ROOT}/baseline.json" "${TEST_ROOT}/compact.json"
    load_baseline "${TEST_ROOT}/compact.json"
    assert_equals "number of controls" "3" "${#BASELINE_STATUS[@]}"
    assert_equals "6.2.1" "FAIL" "${BASELINE_STATUS[6.2.1]:-}"
}

test_baseline_diff_counts_every_change_once() {
    local before after counter summary numbers
    setup_test_root

    while read -r before after counter; do
        CURRENT_TEST="test_baseline_diff_counts_every_change_once (${before} to ${after})"
        _save_results 1.1.1 "$before"
        summary=$(_diff_results 1.1.1 "$after" | grep "Summary:" | sed $'s/\033\\[[0-9;]*m//g')
        assert_contains "summary" "1 ${counter}" "$summary"
        numbers=$(grep -oE '[0-9]+' <<< "$summary" | paste -sd+)
        assert_equals "sum of the counters" "1" "$((numbers))"
    done <<'CASES'
PASS FAIL regressed
PASS WARN regressed
WARN FAIL regressed
FAIL PASS improved
WARN PASS improved
FAIL WARN improved
PASS SKIP changed
FAIL SKIP changed
SKIP PASS changed
SKIP FAIL changed
PASS PASS unchanged
FAIL FAIL unchanged
SKIP SKIP unchanged
CASES
}

test_baseline_diff_names_the_changed_control() {
    CURRENT_TEST="test_baseline_diff_names_the_changed_control"
    setup_test_root
    _save_results 1.5.1 PASS
    assert_contains "comparison" "1.5.1" "$(_diff_results 1.5.1 WARN)"
    assert_contains "comparison" "PASS → WARN" "$(_diff_results 1.5.1 WARN)"
}

test_baseline_diff_separates_new_removed_and_left_out_controls() {
    CURRENT_TEST="test_baseline_diff_separates_new_removed_and_left_out_controls"
    local comparison
    setup_test_root
    _save_results 1.1.1 PASS 3.1.1 PASS 5.2.8 PASS
    sed 's/"id": "1.1.1"/"id": "9.9.9"/' "${TEST_ROOT}/baseline.json" > "${TEST_ROOT}/edited.json"
    mv "${TEST_ROOT}/edited.json" "${TEST_ROOT}/baseline.json"

    comparison=$(_diff_results 5.2.8 PASS 6.2.1 PASS)
    assert_contains "summary" "1 unchanged" "$comparison"
    assert_contains "summary" "1 new" "$comparison"
    assert_contains "summary" "1 removed" "$comparison"
    assert_contains "summary" "1 not run" "$comparison"
    assert_contains "removed control" "9.9.9" "$comparison"
}

test_baseline_missing_file() {
    CURRENT_TEST="test_baseline_missing_file"
    local message
    local status=0
    setup_test_root
    message=$(load_baseline "${TEST_ROOT}/missing.json" 2>&1) || status=$?
    assert_equals "exit code" "$EXIT_USAGE" "$status"
    assert_contains "message" "${TEST_ROOT}/missing.json" "$message"
}

test_baseline_without_results_is_refused() {
    CURRENT_TEST="test_baseline_without_results_is_refused"
    local message content
    local status

    for content in "" "not a baseline" '{"controls": []}' '"id": "1.1.1", "status": "\\033[2J%n"'; do
        CURRENT_TEST="test_baseline_without_results_is_refused (${content})"
        status=0
        setup_test_root
        write_root_file "/baseline.json" "$content"
        message=$(load_baseline "${TEST_ROOT}/baseline.json" 2>&1) || status=$?
        assert_equals "exit code" "$EXIT_USAGE" "$status"
        assert_contains "message" "no control results" "$message"
    done
}
