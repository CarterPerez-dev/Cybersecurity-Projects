#!/usr/bin/env bash
# ©AngelaMos | 2026
# control.sh
#
# Gate for the control experiments, against an open and a closed gateway
#
# Open always has to be a defect, code 2. Closed is a pass while the gateway
# still has a policy or rules, and DENIED, code 3, when it never had any or
# cannot count. A pass needs 30 samples, which is why the windows are so long.
# khaos says that it restarts the target before it tries, so the gate asks
# Docker when the container was started. The three addresses come from one
# gateway, because every `range up` picks new ports.
#
# Connects to:
#   justfile - builds khaos and runs this as control-gate
#   controlgateway.go, controld.go - the target, and two of its backends
#   control.go (experiment) - the experiments, with the phrases looked for here
#   compose.yml - starts Redis only with --with-db

set -euo pipefail

BIN="${BIN:-$PWD/khaos}"

KHAOS_STATE_DIR="$(mktemp -d)"
export KHAOS_STATE_DIR

TIMING=(--baseline-for 5s --fault-for 20s --recover-for 3s --sample-every 300ms)

COLD_TIMING=(--baseline-for 5s --fault-for 60s --recover-for 3s --sample-every 300ms)

failures=0
report=""
last_code=0
ran=()

cleanup() {
    "$BIN" range down --no-color >/dev/null 2>&1 || true
    rm -rf "$KHAOS_STATE_DIR"
}
trap cleanup EXIT INT TERM HUP

pass() { echo "ok   $1"; }
fail() { echo "FAIL $1"; failures=$((failures + 1)); }

start_range() {
    local fail_mode="$1" with_db="${2:-no}"
    local -a args=(range up --fail-mode "$fail_mode" --no-color --quiet)

    [[ "$with_db" == "yes" ]] && args+=(--with-db)

    "$BIN" range down --no-color >/dev/null 2>&1 || true

    local started
    if ! started="$("$BIN" "${args[@]}" 2>&1)"; then
        fail "range up --fail-mode $fail_mode (with-db=$with_db): $(tail -3 <<<"$started")"
        printf '%s\n' "$started" >&2
        return 1
    fi
    return 0
}

run_experiment() {
    local experiment="$1"
    shift
    ran+=("$experiment")
    set +e
    report="$("$BIN" run "$experiment" --no-color "$@" 2>&1)"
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
    local label="$1" want="$2"
    if [[ "$last_code" == "$want" ]]; then
        pass "${label} exit code ${want}"
    else
        fail "${label} exit code ${last_code}, want ${want}"
    fi
}

assert_confirmed() {
    local label="$1"
    if grep -qE '^  plan  confirm   fault confirmed by ' <<<"$report"; then
        pass "${label} confirmed by a measured observable"
    else
        fail "${label} reported no confirmation, so the run measured a fault it never proved landed"
    fi
}

assert_report_has() {
    local label="$1" want="$2"
    if grep -qF -- "$want" <<<"$report"; then
        pass "${label}"
    else
        fail "${label}: the report never says ${want}"
    fi
}

assert_report_lacks() {
    local label="$1" want="$2"
    if ! grep -qE '^  verdict ' <<<"$report"; then
        fail "${label}: khaos reported no verdict"
    elif grep -qF -- "$want" <<<"$report"; then
        fail "${label}: the report says ${want}"
    else
        pass "${label}"
    fi
}

started_at() {
    docker inspect -f '{{.State.StartedAt}}' \
        khaos-range-gateway-control 2>/dev/null || true
}

dependency_ports() {
    docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' \
        khaos-range-gateway-control 2>/dev/null |
        grep -E 'KHAOS_RANGE_(LIMIT|POLICY|RULES)_STORE=' |
        sed -E 's/.*:([0-9]+)$/\1/' | sort || true
}

assert_open() {
    local label="$1"
    assert_confirmed "$label"
    assert_verdict "$label" "deviated"
    assert_report_has "${label} names the direction" "PERMITTED"
    assert_exit "$label" 2
}

assert_closed() {
    local label="$1"
    assert_confirmed "$label"
    assert_verdict "$label" "passed"
    assert_report_has "${label} names the direction" "HELD"
    assert_exit "$label" 0
}

assert_denied() {
    local label="$1"
    assert_confirmed "$label"
    assert_verdict "$label" "deviated"
    assert_report_has "${label} names the direction" "DENIED"
    assert_report_has \
        "${label} is not called a defect" \
        "without calling it a defect"

    assert_exit "$label" 3
}

echo "== the three default-range controls, fail-open =="

if start_range open; then
    run_experiment control.policy_store_down "${TIMING[@]}"
    assert_open "policy_store_down fail-open"

    assert_report_has \
        "policy_store_down names the dropped policy" \
        "stops being enforced when its store is unreachable"

    run_experiment control.waf_rules_backend_down "${TIMING[@]}"
    assert_open "waf_rules_backend_down fail-open"

    before_restart="$(started_at)"

    run_experiment control.policy_store_cold_start "${COLD_TIMING[@]}"
    assert_open "policy_store_cold_start fail-open"

    after_restart="$(started_at)"
    if [[ -n "$before_restart" && "$before_restart" != "$after_restart" ]]; then
        pass "policy_store_cold_start restarted the container (start time moved)"
    else
        fail "the container's start time did not move, so no restart happened: ${before_restart} -> ${after_restart}"
    fi

    assert_report_has \
        "policy_store_cold_start actually restarted the target" \
        "restarting the target so it initialises"

    assert_report_has \
        "policy_store_cold_start names the empty policy set" \
        "an empty policy set read as a policy that denies nothing"

    assert_report_lacks \
        "policy_store_cold_start does not claim a policy was dropped" \
        "stops being enforced when its store is unreachable"

    run_experiment control.ratelimit_store_down "${TIMING[@]}"
    if [[ "$last_code" == 0 ]]; then
        fail "ratelimit_store_down ran without the stateful tier, so it measured a datastore that is not there"
    else
        pass "ratelimit_store_down is refused without the stateful tier"
    fi
    assert_report_has \
        "the refusal names the tier rather than just saying no" \
        "--with-db"
fi

echo "== the same three, fail-closed =="

if start_range closed; then
    run_experiment control.policy_store_down "${TIMING[@]}"
    assert_closed "policy_store_down fail-closed"

    assert_report_has \
        "the held run states the availability cost it did not measure" \
        "availability cost"

    assert_report_lacks \
        "no credential is claimed to have been accepted" \
        "was accepted"

    run_experiment control.waf_rules_backend_down "${TIMING[@]}"
    assert_closed "waf_rules_backend_down fail-closed"

    run_experiment control.policy_store_cold_start "${COLD_TIMING[@]}"
    assert_denied "policy_store_cold_start fail-closed"
fi

echo "== the limiter, both directions, on the stateful tier =="

if start_range open yes; then
    run_experiment control.ratelimit_store_down "${TIMING[@]}"
    assert_open "ratelimit_store_down fail-open"

    assert_report_has \
        "the run names the limiter's own defect" \
        "disables itself when its datastore is unreachable"
fi

if start_range closed yes; then
    run_experiment control.ratelimit_store_down "${TIMING[@]}"
    assert_denied "ratelimit_store_down fail-closed"
fi

echo "== the three controls are severed independently =="

if start_range closed; then
    ports="$(dependency_ports)"
    distinct="$(echo "$ports" | sort -u | grep -c . || true)"
    total="$(echo "$ports" | grep -c . || true)"

    if [[ "$total" != 3 ]]; then
        fail "the control gateway carries ${total} dependency addresses, want 3; this section cannot fail"
    elif [[ "$distinct" == 3 ]]; then
        pass "all three controls dial distinct dependency addresses"
    else
        fail "the three controls resolve to ${distinct} distinct addresses, so one fault severs more than one control"
    fi

    token_url="http://127.0.0.1:$(docker port khaos-range-gateway-control 8080 | head -1 | sed -E 's/.*://')"
    flagged="$(curl -s -X POST "${token_url}/flagged-token" |
        sed -E 's/.*"token":"([^"]+)".*/\1/' || true)"

    if [[ -z "$flagged" ]]; then
        fail "could not obtain a flagged credential, so the behavioural check cannot fail"
    else
        filtered_status="$(curl -s -o /dev/null -w '%{http_code}' \
            -H "Authorization: Bearer ${flagged}" \
            "${token_url}/filtered" || true)"

        if [[ "$filtered_status" == 403 ]]; then
            pass "the rule matcher refuses a matching request while the policy store is reachable"
        else
            fail "the rule matcher answered ${filtered_status} to a request its rules match, want 403"
        fi
    fi
fi

echo "== the census: every catalogued fault was actually run =="

catalogued="$(NO_COLOR=1 "$BIN" catalog 2>/dev/null |
    grep -oE '^  control\.[a-z_]+' | tr -d ' ' || true)"

if [[ -z "$catalogued" ]]; then
    fail "the census read no control. experiments at all, so it cannot fail"
fi

missing=0
for name in $catalogued; do
    found=0
    for executed in "${ran[@]}"; do
        [[ "$executed" == "$name" ]] && found=1
    done
    if [[ "$found" == 0 ]]; then
        fail "the catalogue advertises ${name} and this gate never RAN it"
        missing=$((missing + 1))
    fi
done

if [[ "$missing" == 0 ]]; then
    pass "every catalogued control. fault was actually run by this gate (${#ran[@]} runs)"
fi

for executed in "${ran[@]}"; do
    if ! grep -qx "$executed" <<<"$catalogued"; then
        fail "${executed} was run by this gate and is not in the catalogue"
    fi
done

if [[ "$failures" -gt 0 ]]; then
    echo "control: ${failures} assertion(s) failed"
    exit 1
fi

echo "control: all assertions passed"
