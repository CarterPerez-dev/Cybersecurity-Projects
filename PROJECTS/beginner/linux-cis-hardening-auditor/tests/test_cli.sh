#!/usr/bin/env bash
# ©AngelaMos | 2026
# test_cli.sh
#
# Tests for the command line entry point
#
# Runs src/cisaudit.sh as a child process, the way users do, and checks
# its exit code, its report and its messages. Covers starting through a
# symbolic link, stopping on a Bash that is too old, rejecting option
# values that would audit nothing, level selection, thresholds, auditing
# "/" through --test-root, and scanned configuration values that contain
# shell code, terminal escape sequences, or plain words where a number
# belongs. The baseline options are tested here from end to end: a file
# that is no baseline stops the run, a comparison comes before the save,
# and it never mixes with a JSON or HTML report on standard output.
#
# Connects to:
#   src/cisaudit.sh       - entry point under test
#   tests/test_helpers.sh - setup_test_root, write_root_file,
#                            assert_equals, assert_contains,
#                            assert_missing, assert_json_valid

_cli() {
    CLI_STATUS=0
    CLI_OUTPUT=$(bash "${PROJECT_DIR}/src/cisaudit.sh" -q "$@" \
        < /dev/null 2> "${TEST_ROOT}/stderr") || CLI_STATUS=$?
    CLI_ERRORS=$(< "${TEST_ROOT}/stderr")
}

_reported_status() {
    python3 -c '
import json, sys
controls = json.load(sys.stdin)["controls"]
print(" ".join(c["status"] for c in controls if c["id"] == sys.argv[1]))
' "$1" <<< "$CLI_OUTPUT" 2>/dev/null || echo "no report"
}

test_cli_starts_through_a_symbolic_link() {
    CURRENT_TEST="test_cli_starts_through_a_symbolic_link"
    setup_test_root
    ln -s "${PROJECT_DIR}/src/cisaudit.sh" "${TEST_ROOT}/cisaudit"
    ln -s cisaudit "${TEST_ROOT}/cisaudit-again"
    assert_equals "one link" "cisaudit v${VERSION}" "$("${TEST_ROOT}/cisaudit" --version 2>&1)"
    assert_equals "two links" "cisaudit v${VERSION}" "$("${TEST_ROOT}/cisaudit-again" --version 2>&1)"
}

test_cli_stops_first_on_a_bash_that_is_too_old() {
    local required output status
    setup_test_root

    for required in "${BASH_VERSINFO[0]}.$((BASH_VERSINFO[1] + 1))" "$((BASH_VERSINFO[0] + 1)).0"; do
        CURRENT_TEST="test_cli_stops_first_on_a_bash_that_is_too_old (needs ${required})"
        status=0
        sed "s/^MIN_BASH_VERSION=.*/MIN_BASH_VERSION=\"${required}\"/" \
            "${PROJECT_DIR}/src/cisaudit.sh" > "${TEST_ROOT}/cisaudit.sh"
        output=$("$BASH" "${TEST_ROOT}/cisaudit.sh" --version 2>&1) || status=$?
        assert_equals "exit code" "$EXIT_FAIL" "$status"
        assert_equals "message" "cisaudit needs Bash ${required} or newer (found ${BASH_VERSION})" "$output"
    done
}

test_cli_rejects_values_that_select_nothing() {
    local option value
    setup_test_root

    while IFS='|' read -r option value; do
        CURRENT_TEST="test_cli_rejects_values_that_select_nothing (${option} '${value}')"
        _cli -t "${PROJECT_DIR}/testdata/fixtures_fail" -f json "$option" "$value"
        assert_equals "exit code" "$EXIT_USAGE" "$CLI_STATUS"
        assert_equals "report" "" "$CLI_OUTPUT"
        assert_contains "message" "${value:-$option}" "$CLI_ERRORS"
    done <<'CASES'
-l|3
-l|L1
-l|1,2
-l|
-c|7
-c|ssh
-c|3, 5
-c|1,
-c|
-f|xml
-t|/no/such/directory
-t|/dev/null
-t|
--threshold|abc
--threshold|101
--threshold|-5
--threshold|
CASES
}

test_cli_rejects_an_option_without_its_value() {
    local option
    setup_test_root

    for option in -l -f -o -c -b -s -t --threshold; do
        CURRENT_TEST="test_cli_rejects_an_option_without_its_value (${option})"
        _cli "$option"
        assert_equals "exit code" "$EXIT_USAGE" "$CLI_STATUS"
        assert_contains "message" "${option} needs a value" "$CLI_ERRORS"
    done
}

test_cli_rejects_a_baseline_it_cannot_use() {
    local file
    setup_test_root
    mkdir "${TEST_ROOT}/directory"
    write_root_file "/notes.txt" "not a baseline"
    write_root_file "/empty.json" '{"controls": []}'

    for file in missing.json directory notes.txt empty.json; do
        CURRENT_TEST="test_cli_rejects_a_baseline_it_cannot_use (${file})"
        _cli -t "${PROJECT_DIR}/testdata/fixtures" -b "${TEST_ROOT}/${file}"
        assert_equals "exit code" "$EXIT_USAGE" "$CLI_STATUS"
        assert_equals "report" "" "$CLI_OUTPUT"
        assert_contains "message" "$file" "$CLI_ERRORS"
    done
}

test_cli_compares_before_it_saves() {
    CURRENT_TEST="test_cli_compares_before_it_saves"
    local baseline
    setup_test_root
    baseline="${TEST_ROOT}/not/there/yet/latest.json"
    _cli -t "${PROJECT_DIR}/testdata/fixtures" -c 6 -s "$baseline"
    assert_equals "exit code of the first run" "$EXIT_OK" "$CLI_STATUS"

    _cli -t "${PROJECT_DIR}/testdata/fixtures_fail" -c 6 -b "$baseline" -s "$baseline"
    assert_contains "second run" "3 regressed" "$CLI_OUTPUT"

    _cli -t "${PROJECT_DIR}/testdata/fixtures_fail" -c 6 -b "$baseline" -s "$baseline"
    assert_contains "third run" "10 unchanged" "$CLI_OUTPUT"
}

test_cli_keeps_the_comparison_out_of_a_machine_readable_report() {
    CURRENT_TEST="test_cli_keeps_the_comparison_out_of_a_machine_readable_report"
    local baseline
    setup_test_root
    baseline="${TEST_ROOT}/base.json"
    _cli -t "${PROJECT_DIR}/testdata/fixtures" -c 6 -s "$baseline"
    set -- -t "${PROJECT_DIR}/testdata/fixtures_fail" -c 6 -b "$baseline"

    _cli "$@" -f json
    assert_json_valid "$CLI_OUTPUT"
    assert_contains "comparison next to JSON" "3 regressed" "$CLI_ERRORS"

    _cli "$@" -f html
    assert_equals "last line of HTML" "</html>" "$(tail -n 1 <<< "$CLI_OUTPUT")"
    assert_contains "comparison next to HTML" "3 regressed" "$CLI_ERRORS"

    _cli "$@" -f json -o "${TEST_ROOT}/report.json"
    assert_json_valid "${TEST_ROOT}/report.json"
    assert_contains "comparison with a report file" "3 regressed" "$CLI_OUTPUT"

    _cli "$@"
    assert_contains "comparison in the terminal" "3 regressed" "$CLI_OUTPUT"
}

test_cli_reports_on_systems_without_a_version_id() {
    CURRENT_TEST="test_cli_reports_on_systems_without_a_version_id"
    setup_test_root
    write_root_file "/etc/os-release" "NAME=\"Debian GNU/Linux\"\nVERSION_CODENAME=forky\nID=debian"
    _cli -t "$TEST_ROOT" -c 6 -f json
    assert_equals "exit code" "$EXIT_OK" "$CLI_STATUS"
    assert_contains "report" '"os_version": "unknown"' "$CLI_OUTPUT"
}

test_cli_rejects_unknown_options() {
    CURRENT_TEST="test_cli_rejects_unknown_options"
    setup_test_root
    _cli --levels 1
    assert_equals "exit code" "$EXIT_USAGE" "$CLI_STATUS"
    assert_contains "message" "--levels" "$CLI_ERRORS"
}

test_cli_level_2_includes_level_1() {
    CURRENT_TEST="test_cli_level_2_includes_level_1"
    local root="${PROJECT_DIR}/testdata/fixtures_fail"
    setup_test_root
    _cli -t "$root" -l 2 -f json
    assert_equals "a Level 2 control" "FAIL" "$(_reported_status 5.2.5)"
    assert_equals "a Level 1 control" "FAIL" "$(_reported_status 5.2.8)"

    _cli -t "$root" -l 1 -f json
    assert_equals "a Level 2 control in a Level 1 audit" "" "$(_reported_status 5.2.5)"
    assert_equals "a Level 1 control in a Level 1 audit" "FAIL" "$(_reported_status 5.2.8)"
}

test_cli_threshold_compares_decimals() {
    local expected root threshold
    setup_test_root

    while read -r expected root threshold; do
        CURRENT_TEST="test_cli_threshold_compares_decimals (${root} against ${threshold})"
        _cli -t "${PROJECT_DIR}/testdata/${root}" -c 6 --threshold "$threshold"
        assert_equals "exit code" "$expected" "$CLI_STATUS"
    done <<'CASES'
0 fixtures 100
0 fixtures 99.9
0 fixtures 100%
1 fixtures_fail 80
1 fixtures_fail 80.5
1 fixtures_fail 90%
0 fixtures_fail 0
CASES
}

test_cli_threshold_is_exact_to_one_decimal() {
    CURRENT_TEST="test_cli_threshold_is_exact_to_one_decimal"
    local root="${PROJECT_DIR}/testdata/fixtures_fail"
    local score above
    setup_test_root
    _cli -t "$root" -f json
    read -r score above < <(python3 -c '
import json, sys
score = json.load(sys.stdin)["summary"]["score_percent"]
print(score, round(score + 0.1, 1))' <<< "$CLI_OUTPUT")

    _cli -t "$root" --threshold "$score"
    assert_equals "exit code at ${score}" "$EXIT_OK" "$CLI_STATUS"
    _cli -t "$root" --threshold "$above"
    assert_equals "exit code at ${above}" "$EXIT_FAIL" "$CLI_STATUS"
}

test_cli_audits_the_root_directory_live() {
    local root
    setup_test_root

    for root in / // /. /etc/..; do
        CURRENT_TEST="test_cli_audits_the_root_directory_live (${root})"
        _cli -t "$root" -c 6 -f json
        assert_equals "exit code" "$EXIT_OK" "$CLI_STATUS"
        assert_equals "mentions of test mode" "0" \
            "$(grep -c 'test mode\|live system' <<< "$CLI_OUTPUT")"
    done
}

test_scanned_values_are_never_executed() {
    local id category path setting payload
    setup_test_root
    payload="BASH_VERSINFO[\$(id>${TEST_ROOT}/executed)0]"

    while IFS='|' read -r id category path setting; do
        CURRENT_TEST="test_scanned_values_are_never_executed (${setting})"
        write_root_file "$path" "${setting/PAYLOAD/$payload}"
        _cli -t "$TEST_ROOT" -c "$category" -f json
        assert_equals "$id" "FAIL" "$(_reported_status "$id")"
        assert_missing "${TEST_ROOT}/executed"
        rm -f "${TEST_ROOT}/executed"
    done <<'CASES'
5.2.6|5|/etc/ssh/sshd_config|MaxAuthTries PAYLOAD
5.2.14|5|/etc/ssh/sshd_config|LoginGraceTime PAYLOAD
5.4.1|5|/etc/login.defs|PASS_MAX_DAYS PAYLOAD
5.4.2|5|/etc/login.defs|PASS_MIN_DAYS PAYLOAD
5.4.3|5|/etc/login.defs|PASS_WARN_AGE PAYLOAD
4.2.3|4|/etc/rsyslog.conf|$FileCreateMode PAYLOAD
4.2.3|4|/etc/rsyslog.conf|$FileCreateMode 0,PAYLOAD
CASES
}

test_scanned_values_never_control_the_terminal() {
    CURRENT_TEST="test_scanned_values_never_control_the_terminal"
    local title=$'\033]0;'
    setup_test_root
    write_root_file "/etc/ssh/sshd_config" 'LogLevel \033]0;owned\0007QUIET'
    write_root_file "/etc/os-release" 'ID=\\033]0;owned\\007debian\nVERSION_ID="\033]0;owned\000712"'
    bash "${PROJECT_DIR}/src/cisaudit.sh" -t "$TEST_ROOT" -c 5 \
        > "${TEST_ROOT}/stdout" 2> "${TEST_ROOT}/stderr"
    assert_equals "title sequences in the report" "0" \
        "$(grep -cF "$title" "${TEST_ROOT}/stdout" || true)"
    assert_equals "title sequences in the messages" "0" \
        "$(grep -cF "$title" "${TEST_ROOT}/stderr" || true)"
    assert_contains "evidence" "LogLevel = ?]0;owned?QUIET" "$(< "${TEST_ROOT}/stdout")"
}

test_threshold_text_is_never_executed() {
    CURRENT_TEST="test_threshold_text_is_never_executed"
    setup_test_root
    _cli -t "${PROJECT_DIR}/testdata/fixtures" -c 6 \
        --threshold "BASH_VERSINFO[\$(touch ${TEST_ROOT}/executed)0]"
    assert_equals "exit code" "$EXIT_USAGE" "$CLI_STATUS"
    assert_missing "${TEST_ROOT}/executed"
}

test_words_where_numbers_belong_do_not_stop_the_audit() {
    CURRENT_TEST="test_words_where_numbers_belong_do_not_stop_the_audit"
    setup_test_root
    write_root_file "/etc/login.defs" "PASS_MAX_DAYS never"
    write_root_file "/etc/ssh/sshd_config" "MaxAuthTries six"
    _cli -t "$TEST_ROOT" -c 5 -f json
    assert_equals "exit code" "$EXIT_OK" "$CLI_STATUS"
    assert_equals "5.4.1" "FAIL" "$(_reported_status 5.4.1)"
    assert_equals "5.2.6" "FAIL" "$(_reported_status 5.2.6)"
    assert_equals "messages" "" "$CLI_ERRORS"
}
