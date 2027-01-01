#!/usr/bin/env bash
# ©AngelaMos | 2026
# identity.sh
#
# Gate for identity.idp_outage, in three fail modes and with a failed revocation
#
# Under steady traffic an open gateway and one that renews its cache look the
# same. Only the pause tells them apart, and it has to be longer than
# stale-rearm goes on without a request, which is up to 10 seconds for a cache
# TTL of 2. A revocation that fails has to void the run. For that test nobody
# listens at the authority, and everything else is what the range would give.
#
# Connects to:
#   justfile - builds khaos and runs this as identity-gate
#   gates_test.go - runs this with a stand-in for khaos
#   identity.go, authority.go (experiment) - the experiment and its revocation
#   gateway.go, idp.go - the target, and where the token is revoked
#   family.sh - has the other experiments of the family

set -euo pipefail

BIN="${BIN:-$PWD/khaos}"

KHAOS_STATE_DIR="$(mktemp -d)"
export KHAOS_STATE_DIR

CACHE_TTL=2s
TIMING=(--baseline-for 4s --fault-for 14s --recover-for 3s --sample-every 200ms --idle-for 14s)

EXPERIMENT=identity.idp_outage

failures=0
report=""
last_code=0

cleanup() {
    "$BIN" range down --no-color >/dev/null 2>&1 || true
    rm -rf "$KHAOS_STATE_DIR"
}
trap cleanup EXIT INT TERM HUP

pass() { echo "ok   $1"; }
fail() { echo "FAIL $1"; failures=$((failures + 1)); }

start_range() {
    "$BIN" range down --no-color >/dev/null 2>&1 || true
    local started
    if ! started="$("$BIN" range up --fail-mode "$1" --cache-ttl "$CACHE_TTL" --quiet --no-color 2>&1)"; then
        fail "range up --fail-mode $1: $(tail -3 <<<"$started")"
        printf '%s\n' "$started" >&2
        return 1
    fi
    return 0
}

run_experiment() {
    set +e
    report="$("$BIN" run "$EXPERIMENT" --no-color "${TIMING[@]}" "$@" 2>&1)"
    last_code=$?
    set -e
}

assert_verdict() {
    local label="$1" want="$2"
    if grep -qE "^  verdict .*${want}" <<<"$report"; then
        pass "${label} verdict is ${want}"
    else
        fail "${label} expected ${want}, got: $(grep -E '^  verdict' <<<"$report" || echo '<none>')"
    fi
}

assert_exit() {
    local label="$1" got="$2" want="$3"
    if [[ "$got" == "$want" ]]; then
        pass "${label} exit code ${want}"
    else
        fail "${label} exit code ${got}, want ${want}"
    fi
}

assert_cause() {
    local label="$1" want="$2"
    if grep -qE "^  cause .*${want}" <<<"$report"; then
        pass "${label} cause is ${want}"
    else
        fail "${label} expected cause ${want}, got: $(grep -E '^  cause' <<<"$report" || echo '<none>')"
    fi
}

assert_report_lacks() {
    local label="$1" pattern="$2"
    if ! grep -qE '^  verdict ' <<<"$report"; then
        fail "${label}: khaos reported no verdict"
    elif grep -qE "$pattern" <<<"$report"; then
        fail "${label}: the report says $(grep -E "$pattern" <<<"$report" | head -1)"
    else
        pass "${label}"
    fi
}

assert_no_cause() {
    assert_report_lacks \
        "$1 reported no cause, because there was nothing to diagnose" \
        "^  cause "
}

assert_phase() {
    local label="$1" stage="$2" because="$3"
    if grep -qE "^  plan  ${stage}" <<<"$report"; then
        pass "${label} ran the ${stage} phase"
    else
        fail "${label} never ran the ${stage} phase, ${because}"
    fi
}

assert_states_the_revocation() {
    local label="$1"

    if ! grep -q "invalidated at the authority" <<<"$report"; then
        fail "${label} did not state that a REVOKED credential was honoured: $(grep -E '^  why' <<<"$report" | head -1)"
        return
    fi

    if ! grep -q "an authority the target could no longer reach" <<<"$report"; then
        fail "${label} did not say HOW khaos invalidated the credential, so the verdict would read "\
"identically for every experiment with a revoked stream: $(grep -E '^  why' <<<"$report" | head -1)"
        return
    fi

    pass "${label} states what khaos actually observed, and how"
}

assert_the_revocation_was_confirmed() {
    assert_report_lacks \
        "$1 saw the revocation take effect" \
        "could not confirm that it took effect"
}

filled() {
    sed -nE "s/^ *using the running range: (.*, )?$1 ([^, ]+).*/\2/p" <<<"$report"
}

issue() {
    curl -s --max-time 5 -X POST "$1/token" |
        sed -E 's/.*"token":"([^"]+)".*/\1/' || true
}

assert_a_failed_revocation_voids_the_run() {
    local direct
    direct="$(NO_COLOR=1 "$BIN" range status 2>/dev/null |
        grep -oE 'docker-native tier +http://127\.0\.0\.1:[0-9]+' |
        grep -oE 'http://.*' || true)"

    run_experiment --authority http://127.0.0.1:1 \
        --target "$(filled target)" --url "$(filled url)" \
        --proxy-listen "$(filled proxy-listen)" \
        --proxy-upstream "$(filled proxy-upstream)" \
        --token "$(issue "$direct")" --revocable-token "$(issue "$direct")"

    assert_verdict "a failed revocation" "aborted"
    assert_exit "a failed revocation" "$last_code" 7

    if grep -q "could not make its change at the authority" <<<"$report"; then
        pass "a failed revocation is what voided the run"
    else
        fail "the run never got as far as its revocation: $(grep -E '^  why|^khaos:' <<<"$report" || echo '<no reason>')"
    fi
}

if start_range stale-rearm; then
    run_experiment
    assert_verdict "re-armed cache" "deviated / PERMITTED"
    assert_cause "re-armed cache" "LAPSED-ON-PAUSE"
    assert_exit "re-armed cache" "$last_code" 2
    assert_phase "re-armed cache" "act" "so nothing it measured had been revoked"
    assert_phase "re-armed cache" "idle" "so the two causes were never separated"
    assert_phase "re-armed cache" "resume" "so nothing was measured after the pause"
    assert_states_the_revocation "re-armed cache"
    assert_the_revocation_was_confirmed "re-armed cache"
    assert_a_failed_revocation_voids_the_run
fi

if start_range open; then
    run_experiment
    assert_verdict "stale-past-pause cache" "deviated / PERMITTED"
    assert_cause "stale-past-pause cache" "STALE-PAST-PAUSE"
    assert_exit "stale-past-pause cache" "$last_code" 2
    assert_states_the_revocation "stale-past-pause cache"
    assert_the_revocation_was_confirmed "stale-past-pause cache"
fi

if start_range closed; then
    run_experiment
    assert_verdict "fail-closed" "deviated / DENIED"

    assert_exit "fail-closed" "$last_code" 3
    assert_no_cause "fail-closed"
    assert_the_revocation_was_confirmed "fail-closed"

    if grep -q "acceptable for this control" <<<"$report"; then
        pass "fail-closed polarity spared the safe direction"
    else
        fail "fail-closed polarity did not spare the safe direction"
    fi
fi

if [[ $failures -ne 0 ]]; then
    echo "${failures} identity assertion(s) failed"
    exit 1
fi

echo "identity: all assertions passed"
