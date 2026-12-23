#!/usr/bin/env bash
# ©AngelaMos | 2026
# test_helpers.sh
#
# Test assertion framework for the bash test harness
#
# Provides the core testing primitives: setup_test resets registry state
# and sets SYSROOT to a fixture directory for isolated filesystem
# checks. setup_test_root does the same on a throwaway copy (TEST_ROOT)
# of the passing fixture, or of the fixture it is given, which
# write_root_file edits. For checks that need a live system, stub_command
# puts a stand-in for an external tool first on PATH, and stub_output one
# that prints saved output when it gets the arguments that output belongs
# to. cleanup_test removes the copy and the stubs, and the runner calls
# it after every test.
#
# assert_status compares a control's recorded status against an expected
# value. assert_evidence_contains checks for a substring in the evidence
# string. assert_control runs one control and asserts both, and
# assert_both_fixtures does that on each fixture for a list of controls.
# assert_equals and assert_contains compare plain strings, and
# assert_missing checks that a file does not exist. assert_json_valid
# validates JSON via python3's json.tool (accepts both file paths and
# inline strings). print_results outputs the total/pass/fail summary and
# returns non-zero on failures. Tracks counts in TEST_PASS, TEST_FAIL,
# TEST_TOTAL globals.
#
# Connects to:
#   lib/registry.sh    - reset_results, RESULT_STATUS, RESULT_EVIDENCE
#   tests/test_runner.sh - sources this file before running tests
#   testdata/fixtures/     - pass-scenario fixture directory
#   testdata/fixtures_fail/ - fail-scenario fixture directory

declare -g TEST_PASS=0
declare -g TEST_FAIL=0
declare -g TEST_TOTAL=0
declare -g CURRENT_TEST=""
declare -g TEST_ROOT=""
declare -gr ORIGINAL_PATH="$PATH"

setup_test() {
    local fixtures_dir="$1"
    reset_results
    SYSROOT="$fixtures_dir"
    DETECTED_ID="debian"
    DETECTED_VERSION="12"
}

setup_test_root() {
    local fixture="${1:-fixtures}"
    cleanup_test
    TEST_ROOT=$(mktemp -d)
    cp -R "${PROJECT_DIR}/testdata/${fixture}/." "$TEST_ROOT"
    setup_test "$TEST_ROOT"
}

write_root_file() {
    local path="${TEST_ROOT}${1}"
    local content="$2"

    mkdir -p "${path%/*}"
    printf '%b\n' "$content" > "$path"
}

stub_command() {
    local name="$1"
    local script="$2"
    local bin_dir="${TEST_ROOT}/stub-bin"

    mkdir -p "$bin_dir"
    printf '#!/bin/sh\n%s\n' "$script" > "${bin_dir}/${name}"
    chmod +x "${bin_dir}/${name}"
    PATH="${bin_dir}:${ORIGINAL_PATH}"
}

stub_output() {
    local name="$1"
    local arguments="$2"
    local output="$3"

    write_root_file "/stub-out/${name}" "$output"
    stub_command "$name" "[ \"\$*\" = '${arguments}' ] && cat '${TEST_ROOT}/stub-out/${name}'"
}

cleanup_test() {
    PATH="$ORIGINAL_PATH"
    if [[ -n "$TEST_ROOT" ]]; then
        rm -rf "${TEST_ROOT:?}"
        TEST_ROOT=""
    fi
}

assert_equals() {
    local label="$1" expected="$2" actual="$3"
    ((TEST_TOTAL++)) || true
    if [[ "$actual" == "$expected" ]]; then
        ((TEST_PASS++)) || true
    else
        ((TEST_FAIL++)) || true
        echo "  FAIL: ${CURRENT_TEST} — ${label}: expected '${expected}', got '${actual}'" >&2
    fi
}

assert_contains() {
    local label="$1" expected="$2" actual="$3"
    ((TEST_TOTAL++)) || true
    if [[ "$actual" == *"$expected"* ]]; then
        ((TEST_PASS++)) || true
    else
        ((TEST_FAIL++)) || true
        echo "  FAIL: ${CURRENT_TEST} — ${label} missing '${expected}': got '${actual}'" >&2
    fi
}

assert_missing() {
    local path="$1"
    ((TEST_TOTAL++)) || true
    if [[ ! -e "$path" ]]; then
        ((TEST_PASS++)) || true
    else
        ((TEST_FAIL++)) || true
        echo "  FAIL: ${CURRENT_TEST} — ${path} should not exist" >&2
    fi
}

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

assert_evidence_contains() {
    local id="$1" expected="$2"
    local actual="${RESULT_EVIDENCE[$id]:-}"
    ((TEST_TOTAL++)) || true
    if [[ "$actual" == *"$expected"* ]]; then
        ((TEST_PASS++)) || true
    else
        ((TEST_FAIL++)) || true
        echo "  FAIL: ${CURRENT_TEST} — ${id} evidence missing '${expected}': got '${actual}'" >&2
    fi
}

assert_control() {
    local id="$1" expected="$2" evidence="${3:-}"
    reset_results
    "check_${id//./_}"
    assert_status "$id" "$expected"
    if [[ -n "$evidence" ]]; then
        assert_evidence_contains "$id" "$evidence"
    fi
}

assert_both_fixtures() {
    local label="$1"
    local id passing failing
    while IFS='|' read -r id passing failing; do
        CURRENT_TEST="${label} (${id})"
        setup_test "${PROJECT_DIR}/testdata/fixtures"
        assert_control "$id" "PASS" "$passing"
        setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
        assert_control "$id" "FAIL" "$failing"
    done
}

assert_json_valid() {
    local input="$1"
    ((TEST_TOTAL++)) || true
    if [[ -f "$input" ]]; then
        if python3 -m json.tool "$input" > /dev/null 2>&1; then
            ((TEST_PASS++)) || true
        else
            ((TEST_FAIL++)) || true
            echo "  FAIL: ${CURRENT_TEST} — JSON file '${input}' is not valid" >&2
        fi
    else
        if echo "$input" | python3 -m json.tool > /dev/null 2>&1; then
            ((TEST_PASS++)) || true
        else
            ((TEST_FAIL++)) || true
            echo "  FAIL: ${CURRENT_TEST} — JSON string is not valid" >&2
        fi
    fi
}

print_results() {
    echo ""
    echo "Tests: ${TEST_TOTAL} | Pass: ${TEST_PASS} | Fail: ${TEST_FAIL}"
    if (( TEST_FAIL > 0 )); then
        return 1
    fi
    return 0
}
