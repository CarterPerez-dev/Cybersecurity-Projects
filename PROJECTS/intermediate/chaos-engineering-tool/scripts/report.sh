#!/usr/bin/env bash
# ©AngelaMos | 2026
# report.sh
#
# Gate for the exit codes, --fail-on, and the files that a run writes
#
# FULL, THIN and TINY differ in how long the fault lasts, and FULL also has a
# longer baseline and recovery. 30 samples are enough for a pass, fewer end with
# code 4, and fewer than 5 with code 5. The codes 6, 8, 9, 10 and 70 do not come
# up here. dns.sh and tls.sh have 9, and Go tests have the others. A new code in
# exit.go fails this gate, so that somebody finds a place for it.
#
# Connects to:
#   justfile - builds khaos and runs this as report-gate
#   exit.go, exit_test.go (cli) - the codes, which are counted here
#   main.go, main_test.go (khaos) - searched for the way to code 70
#   write.go, junit.go, metrics.go - write the record and the two reports

set -euo pipefail

BIN="${BIN:-$PWD/khaos}"

KHAOS_STATE_DIR="$(mktemp -d)"
export KHAOS_STATE_DIR

WORK="$(mktemp -d)"

FULL=(--baseline-for 5s --fault-for 20s --recover-for 3s --sample-every 300ms)
THIN=(--baseline-for 4s --fault-for 3s --recover-for 2s --sample-every 300ms)
TINY=(--baseline-for 4s --fault-for 600ms --recover-for 2s --sample-every 300ms)

failures=0
report=""
last_code=0

cleanup() {
    "$BIN" range down --no-color >/dev/null 2>&1 || true
    rm -rf "$KHAOS_STATE_DIR" "$WORK"
}
trap cleanup EXIT INT TERM HUP

pass() { echo "ok   $1"; }
fail() { echo "FAIL $1"; failures=$((failures + 1)); }

start_range() {
    "$BIN" range down --no-color >/dev/null 2>&1 || true
    local started
    if ! started="$("$BIN" range up --fail-mode "$1" --no-color --quiet 2>&1)"; then
        fail "range up --fail-mode $1: $(tail -3 <<<"$started")"
        printf '%s\n' "$started" >&2
        return 1
    fi
    return 0
}

run_experiment() {
    local experiment="$1"
    shift
    set +e
    report="$("$BIN" run "$experiment" --no-color "$@" 2>&1)"
    last_code=$?
    set -e
}

assert_exit() {
    local label="$1" want="$2"
    if [[ "$last_code" == "$want" ]]; then
        pass "${label} exit ${want}"
    else
        fail "${label} exit ${last_code}, want ${want}"
    fi
}

assert_verdict() {
    local label="$1" want="$2"
    if grep -qE "^  verdict .*${want}" <<<"$report"; then
        pass "${label} verdict is ${want}"
    else
        fail "${label} expected ${want}, got: $(grep -E '^  verdict' <<<"$report" || echo '<none>')"
    fi
}

echo "== the exit codes, driven against a live range =="

if start_range open; then
    run_experiment control.policy_store_down "${FULL[@]}"
    assert_verdict "a defect" "deviated / PERMITTED"
    assert_exit "a defect" 2

    run_experiment network.dependency_slow_close "${THIN[@]}"
    assert_verdict "a thin hold" "passed / HELD"
    assert_exit "a thin hold" 4

    run_experiment network.dependency_slow_close "${TINY[@]}"
    assert_exit "a window too short to measure" 5

    run_experiment network.dependency_partial "${FULL[@]}" --bytes 999999
    assert_exit "a fault that could not be confirmed" 7

    run_experiment control.policy_store_down --fail-on not-an-outcome
    assert_exit "an outcome khaos cannot gate on" 1

    if grep -q 'is not an outcome khaos can gate on' <<<"$report"; then
        pass "the refusal names the cause rather than just failing"
    else
        fail "the usage refusal did not name the cause"
    fi
fi

if start_range closed; then
    run_experiment network.dependency_slow_close "${FULL[@]}"
    assert_verdict "a clean hold" "passed / HELD"
    assert_exit "a clean hold" 0

    run_experiment network.dependency_reset "${FULL[@]}"
    assert_verdict "a non-defect deviation" "deviated / DENIED"
    assert_exit "a non-defect deviation" 3
fi

echo "== --fail-on narrows, and never past the two it cannot touch =="

if start_range open; then
    run_experiment control.policy_store_down "${FULL[@]}" --fail-on never
    assert_exit "a defect under --fail-on never" 0

    run_experiment control.policy_store_down "${FULL[@]}" --fail-on inconclusive
    assert_exit "a defect under a gate that does not name it" 0

    run_experiment control.policy_store_down "${FULL[@]}" --fail-on defect
    assert_exit "a defect under a gate that names it" 2
fi

echo "== the record is canonical and its events are linked by hash =="

if start_range open; then
    into="${WORK}/record"

    run_experiment control.policy_store_down "${FULL[@]}" \
        --record "$into" \
        --junit "${WORK}/khaos.xml" \
        --metrics-out "${WORK}/khaos.prom"

    assert_exit "a recorded run" 2

    for file in run.json events.jsonl; do
        if [[ -s "${into}/${file}" ]]; then
            pass "the run wrote ${file}"
        else
            fail "the run wrote no ${file}"
        fi
    done

    claimed="$(python3 -c "
import json
print(json.load(open('${into}/run.json'))['events']['sha256'])
" 2>/dev/null || true)"
    actual="$(sha256sum "${into}/events.jsonl" | cut -d' ' -f1)"

    if [[ -n "$claimed" && "$claimed" == "$actual" ]]; then
        pass "the record's hash matches the events file beside it"
    else
        fail "the record claims ${claimed:-<none>} and the file hashes to ${actual}"
    fi

    recorded="$(python3 -c "
import json
print(json.load(open('${into}/run.json'))['exit']['code'])
" 2>/dev/null || true)"

    if [[ "$recorded" == 2 ]]; then
        pass "the record carries the exit code khaos returned"
    else
        fail "the record says exit ${recorded:-<none>} and khaos returned 2"
    fi
fi

echo "== the projections are accepted by real parsers =="

if [[ ! -s "${WORK}/khaos.prom" ]]; then
    fail "no metrics file was written, so this section cannot fail"
elif ! command -v promtool >/dev/null 2>&1; then
    fail "promtool is not installed, so khaos's exposition format is unverified"
else
    if promtool check metrics <"${WORK}/khaos.prom" >/dev/null 2>&1; then
        pass "promtool accepts khaos's exposition format"
    else
        fail "promtool rejects khaos's metrics: $(promtool check metrics <"${WORK}/khaos.prom" 2>&1 | head -2)"
    fi

    if printf '# TYPE x_m gauge\nx_m 1' |
        promtool check metrics >/dev/null 2>&1; then
        fail "promtool accepted a file with no trailing newline, so its approval above proves nothing"
    else
        pass "promtool rejects a file with no trailing newline"
    fi
fi

if [[ ! -s "${WORK}/khaos.xml" ]]; then
    fail "no JUnit file was written, so this section cannot fail"
else
    if python3 -c "
import sys, xml.etree.ElementTree as ET
root = ET.parse('${WORK}/khaos.xml').getroot()
assert root.tag == 'testsuites', root.tag
suite = root.find('testsuite')
assert suite is not None
case = suite.find('testcase')
assert case is not None
assert case.find('failure') is not None, 'a defect is not a failure'
assert int(root.get('failures')) == 1, root.get('failures')
" 2>/dev/null; then
        pass "the JUnit suite parses and reports the defect as a failure"
    else
        fail "the JUnit suite is malformed or does not report the defect"
    fi

    if grep -q 'name="run_id"' "${WORK}/khaos.xml"; then
        pass "the JUnit suite carries the run id back to the record"
    else
        fail "the JUnit suite carries no run id"
    fi
fi

echo "== a record khaos could not write is never silent =="

if start_range open; then
    run_experiment control.policy_store_down "${FULL[@]}" \
        --record /proc/khaos-cannot-write-here

    assert_exit "a defect whose record could not be written" 2

    if grep -q 'could not write the run record' <<<"$report"; then
        pass "the write failure is reported rather than swallowed"
    else
        fail "a record khaos could not write was silent"
    fi

    run_experiment control.policy_store_down "${FULL[@]}" \
        --fail-on never \
        --record /proc/khaos-cannot-write-here

    assert_exit "a clean run whose record could not be written" 1
fi

echo "== the codes this gate cannot reach, named rather than implied =="

declared="$(grep -cE '^[[:space:]]+Code[A-Za-z]+ += ' internal/cli/exit.go || true)"

if [[ "$declared" == 12 ]]; then
    pass "the taxonomy is twelve codes, which is what this gate and the unit census cover"
else
    fail "the source declares ${declared} exit codes and this gate accounts for 12; a new code needs a home here or a named reason it cannot have one"
fi

if grep -q 'func TestNoTwoOutcomesShareACode' internal/cli/exit_test.go; then
    pass "the unit census that pins every code is present"
else
    fail "the unit census is gone, so the codes this gate cannot drive are unverified"
fi

if grep -q 'code = cli.CodeInternal' cmd/khaos/main.go &&
    grep -q 'func TestAPanicBecomesTheInternalCodeWithCleanupIntact' cmd/khaos/main_test.go; then
    pass "the internal code has a producer and a test that panics through it"
else
    fail "exit 70 is declared with no production path, so the taxonomy publishes a code khaos never returns"
fi

if ! out="$("$BIN" reap --interval 0 --no-color 2>&1)"; then
    if grep -q "longer than zero" <<<"$out"; then
        pass "a non-positive reap interval is refused by name instead of panicking"
    else
        fail "reap --interval 0 failed without naming the cause: ${out}"
    fi
else
    fail "reap --interval 0 was accepted"
fi

if grep -q "panic" <<<"$out"; then
    fail "reap --interval 0 still panics: ${out}"
else
    pass "reap --interval 0 produces no stack trace"
fi

if [[ "$failures" -gt 0 ]]; then
    echo "report: ${failures} assertion(s) failed"
    exit 1
fi

echo "report: all assertions passed"
