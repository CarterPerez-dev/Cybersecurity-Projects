#!/usr/bin/env bash
# ©AngelaMos | 2026
# test_reports.sh
#
# Tests for what the terminal, JSON, and HTML reports have in common
#
# Verifies that every rationale reaches the JSON and HTML reports, that
# all three name the audited machine and show the number of the matching
# CIS recommendation, that the terminal and HTML reports mark the
# controls that do not count toward the score, and that evidence taken
# from a scanned file survives in JSON exactly as it was if it is valid
# UTF-8, while the other two replace the characters a terminal would act
# on. Python reads the JSON back, so these tests do not rely on
# json_escape being right. The score box and the progress bars of the
# terminal report have to stay aligned whatever the length of a score.
#
# Connects to:
#   lib/report_json.sh     - emit_json_report, json_escape
#   lib/report_html.sh     - emit_html_report, html_escape
#   lib/report_terminal.sh - emit_terminal_report
#   lib/registry.sh        - record_result, CTRL_DESCRIPTION
#   tests/test_helpers.sh  - setup_test, setup_test_root, stub_command,
#                             assert_equals, assert_contains,
#                             assert_json_valid

_json_evidence_matches() {
    emit_json_report | python3 -c '
import json, os, sys
evidence = json.loads(sys.stdin.buffer.read())["controls"][0]["evidence"]
print("yes" if evidence.encode() == os.fsencode(sys.argv[1]) else repr(evidence))
' "$1" 2>&1 | tail -n 1
}

_json_rationales() {
    emit_json_report | python3 -c '
import json, sys
for control in json.load(sys.stdin)["controls"]:
    print(control["id"], control.get("description"), sep="\t")
'
}

test_reports_explain_every_control() {
    CURRENT_TEST="test_reports_explain_every_control"
    local id rationale html
    local in_json=0
    local in_html=0
    setup_test "${PROJECT_DIR}/testdata/fixtures"

    for id in "${REGISTERED_IDS[@]}"; do
        record_result "$id" "$STATUS_PASS" "evidence"
    done
    compute_scores

    while IFS=$'\t' read -r id rationale; do
        [[ "$rationale" != "${CTRL_DESCRIPTION[$id]}" ]] || ((++in_json))
    done < <(_json_rationales)
    assert_equals "rationales in JSON" "${#REGISTERED_IDS[@]}" "$in_json"

    html=$(emit_html_report)
    for id in "${REGISTERED_IDS[@]}"; do
        [[ "$html" != *"$(html_escape "${CTRL_DESCRIPTION[$id]}")"* ]] || ((++in_html))
    done
    assert_equals "rationales in HTML" "${#REGISTERED_IDS[@]}" "$in_html"
}

test_reports_name_the_machine() {
    CURRENT_TEST="test_reports_name_the_machine"
    setup_test_root
    stub_command uname "echo audited-machine"
    compute_scores

    assert_contains "JSON" '"hostname": "audited-machine"' "$(emit_json_report)"
    assert_contains "HTML" "audited-machine" "$(emit_html_report)"
    assert_contains "terminal" "audited-machine" "$(emit_terminal_report)"
}

test_reports_show_the_cis_number() {
    CURRENT_TEST="test_reports_show_the_cis_number"
    local json
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_5_2_8
    check_6_2_5
    compute_scores
    json=$(emit_json_report)

    assert_contains "JSON" '"cis_id": "5.1.20"' "$json"
    assert_contains "JSON for a control CIS does not have" '"cis_id": null' "$json"
    assert_json_valid "$json"
    assert_contains "HTML" "CIS 5.1.20" "$(emit_html_report)"
    assert_contains "terminal" "CIS 5.1.20" "$(emit_terminal_report)"
}

test_reports_mark_unscored_controls() {
    CURRENT_TEST="test_reports_mark_unscored_controls"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_1_1_1
    compute_scores
    assert_equals "marks on a scored control in HTML" "0" \
        "$(emit_html_report | grep -c "not scored" || true)"
    assert_equals "marks on a scored control in the terminal" "0" \
        "$(emit_terminal_report | grep -c "NOT SCORED" || true)"

    check_1_3_1
    compute_scores
    assert_contains "HTML" "not scored" "$(emit_html_report)"
    assert_contains "terminal" "NOT SCORED" "$(emit_terminal_report)"
}

test_terminal_report_says_why_a_control_was_skipped() {
    CURRENT_TEST="test_terminal_report_says_why_a_control_was_skipped"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    record_result "6.2.5" "$STATUS_SKIP" "/etc/shadow is not readable (run as root)"
    compute_scores
    assert_contains "report" "/etc/shadow is not readable (run as root)" "$(emit_terminal_report)"
}

test_terminal_score_box_has_straight_borders() {
    local score box
    setup_test "${PROJECT_DIR}/testdata/fixtures"

    for score in "0.0" "96.6" "100.0"; do
        CURRENT_TEST="test_terminal_score_box_has_straight_borders (${score})"
        SCORE_OVERALL="$score"
        box=$(_print_summary_cards | sed -E $'s/\033\\[[0-9;]*m//g; s/┌|┐|└|┘/│/g; s/─/ /g')
        assert_equals "different line widths" "1" \
            "$(awk 'NF { print length($0) }' <<< "$box" | sort -u | wc -l)"
    done
}

test_terminal_progress_bars_start_in_one_column() {
    CURRENT_TEST="test_terminal_progress_bars_start_in_one_column"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    record_result "1.1.1" "$STATUS_PASS" "evidence"
    compute_scores
    assert_equals "different columns" "1" \
        "$(_print_section_table | sed -nE $'s/\033\\[[0-9;]*m//g; s/(█|░).*//p' \
            | awk '{ print length($0) }' | sort -u | wc -l)"
}

test_json_keeps_evidence_exactly_as_it_was() {
    CURRENT_TEST="test_json_keeps_evidence_exactly_as_it_was"
    local code character evidence=""
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    for (( code = 1; code < 128; code++ )); do
        printf -v character '%b' "\\x$(printf '%02x' "$code")"
        evidence+="$character"
    done
    evidence+=$'\xc3\xbc\xe2\x82\xac'

    record_result "5.2.4" "$STATUS_FAIL" "$evidence"
    compute_scores
    assert_equals "evidence read back" "yes" "$(_json_evidence_matches "$evidence")"
}

test_json_replaces_bytes_that_are_not_utf_8() {
    local bytes
    local unknown=$'\xef\xbf\xbd'

    for bytes in $'\xff' $'\xe2\x82' $'\xf5\x80\x80\x80'; do
        CURRENT_TEST="test_json_replaces_bytes_that_are_not_utf_8 (${#bytes} bytes)"
        setup_test "${PROJECT_DIR}/testdata/fixtures"
        record_result "5.2.8" "$STATUS_FAIL" "PermitRootLogin = no${bytes} (expected no)"
        compute_scores
        assert_json_valid "$(emit_json_report)"
        assert_contains "report" "PermitRootLogin = no${unknown}" "$(emit_json_report)"
    done
}

test_evidence_keeps_names_with_accents_apart() {
    CURRENT_TEST="test_evidence_keeps_names_with_accents_apart"
    local evidence="Non-root accounts with UID 0: müller, möller"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    record_result "6.2.4" "$STATUS_FAIL" "$evidence"
    compute_scores
    assert_contains "terminal" "$evidence" "$(emit_terminal_report)"
    assert_contains "HTML" "$evidence" "$(emit_html_report)"
}

test_evidence_cannot_control_the_reader() {
    CURRENT_TEST="test_evidence_cannot_control_the_reader"
    local evidence=$'LogLevel = \033]0;owned\007QUIET <b>'
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    record_result "5.2.4" "$STATUS_FAIL" "$evidence"
    compute_scores
    assert_contains "terminal" "LogLevel = ?]0;owned?QUIET <b>" "$(emit_terminal_report)"
    assert_contains "HTML" "LogLevel = ?]0;owned?QUIET &lt;b&gt;" "$(emit_html_report)"
}
