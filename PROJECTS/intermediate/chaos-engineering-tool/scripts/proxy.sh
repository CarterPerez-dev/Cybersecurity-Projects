#!/usr/bin/env bash
# ©AngelaMos | 2026
# proxy.sh
#
# Gate for the network experiments with khaos's proxy in front of the provider
#
# Every fault has to be confirmed by a measurement that no other fault causes.
# network.dependency_slow_close cannot hurt this range, because a Go client
# knows where an answer ends and does not wait for the close, so it has to
# pass. A pass needs 30 samples, and with fewer the same run has to end with
# code 4. The range of ports and the name of the gateway are copied from
# rangelab.go.
#
# Connects to:
#   justfile - builds khaos and runs this as proxy-gate
#   network.go (experiment), proxy.go - the experiments, and what confirms them
#   gateway.go, idp.go - the target, and the provider behind the proxy
#   rangelab.go - has the ports, and finds the gateway

set -euo pipefail

BIN="${BIN:-$PWD/khaos}"

KHAOS_STATE_DIR="$(mktemp -d)"
export KHAOS_STATE_DIR

TIMING=(--baseline-for 2s --fault-for 8s --recover-for 2s --sample-every 200ms)

EOF_DEPENDENT_FAULT=network.dependency_slow_close

PORT_FLOOR=32768
PORT_CEIL=60000
PROXIED_GATEWAY=khaos-range-gateway-proxied

PROXY_EXPERIMENTS=(
    network.dependency_hang
    network.dependency_reset
    network.dependency_eof
    network.dependency_latency
    network.dependency_partial
    network.dependency_slow_close
)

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
    if ! started="$("$BIN" range up --fail-mode "$1" --quiet --no-color 2>&1)"; then
        fail "range up --fail-mode $1: $(tail -3 <<<"$started")"
        printf '%s\n' "$started" >&2
        return 1
    fi
    return 0
}

run_experiment() {
    local experiment="$1"
    shift

    local -a timing=("${TIMING[@]}")
    if [[ $# -gt 0 ]]; then
        timing=("$@")
    fi

    set +e
    report="$("$BIN" run "$experiment" --no-color "${timing[@]}" 2>&1)"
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

assert_report_lacks() {
    local label="$1" want="$2"
    if ! grep -qE '^  verdict ' <<<"$report"; then
        fail "${label}: khaos reported no verdict"
    elif grep -qF "$want" <<<"$report"; then
        fail "${label}: the report says ${want}"
    else
        pass "${label}"
    fi
}

expected_observable() {
    case "$1" in
        network.dependency_hang)       echo "never through its proxy" ;;
        network.dependency_reset)      echo "resets through its proxy" ;;
        network.dependency_eof)        echo "closes without answering through its proxy" ;;
        network.dependency_latency)    echo "later through khaos's proxy than directly" ;;
        network.dependency_partial)    echo "arrive through khaos's proxy where the dependency answers" ;;
        network.dependency_slow_close) echo "after the last byte, which it does not do directly" ;;
        *) echo "" ;;
    esac
}

assert_confirmed_on_the_socket() {
    local label="$1" want
    want="$(expected_observable "$1")"

    if [[ -z "$want" ]]; then
        fail "${label} has no expected observable, so this gate cannot check it"
        return
    fi

    if grep -qF "$want" <<<"$report"; then
        pass "${label} confirmed by its own measured observable"
    else
        fail "${label} did not report ${want}: $(grep -E '^  plan  confirm' <<<"$report" || echo '<none>')"
    fi
}

assert_observables_are_distinct() {
    local -a seen=()
    local experiment want

    for experiment in "${PROXY_EXPERIMENTS[@]}"; do
        want="$(expected_observable "$experiment")"
        seen+=("$want")
    done

    local unique
    unique="$(printf '%s\n' "${seen[@]}" | sort -u | wc -l)"

    if [[ "$unique" -ne "${#PROXY_EXPERIMENTS[@]}" ]]; then
        fail "only ${unique} distinct observables for ${#PROXY_EXPERIMENTS[@]} faults; a shared string makes this gate decorative"
        return
    fi

    pass "every fault has its own distinct observable (${unique})"
}

assert_an_unconfirmable_fault_is_not_success() {
    set +e
    report="$("$BIN" run network.dependency_partial --no-color "${TIMING[@]}" --bytes 999999 2>&1)"
    last_code=$?
    set -e

    if [[ "$last_code" -eq 0 ]]; then
        fail "a fault khaos could not confirm exited 0 against a target that fails open"
        return
    fi

    if ! grep -qE "^  verdict .*(aborted|probe-error|baseline-not-met)" <<<"$report"; then
        fail "expected an inconclusive verdict, got: $(grep -E '^  verdict' <<<"$report" || echo '<none>')"
        return
    fi

    local epistemic
    epistemic="$(grep -E '^  verdict' <<<"$report" |
        sed -E 's/^  verdict +([a-z-]+).*/\1/' | head -1 || true)"

    local want
    case "$epistemic" in
    aborted) want=7 ;;
    probe-error) want=5 ;;
    baseline-not-met) want=8 ;;
    *)
        fail "could not read an epistemic word out of the verdict: ${epistemic}"
        return
        ;;
    esac

    assert_exit "an unconfirmable fault (${epistemic})" "$last_code" "$want"
}

assert_ran_with_no_flags() {
    local label="$1"
    if grep -q "using the running range" <<<"$report"; then
        pass "${label} ran with no target flags at all"
    else
        fail "${label} did not discover the range on its own"
    fi
}

assert_proxy_bound_where_the_container_looks() {
    local bound expected
    bound="$(grep -oE "fault proxy is listening on [0-9.]+:[0-9]+" <<<"$report" | awk '{print $NF}')"

    if [[ -z "$bound" ]]; then
        fail "the run never said where it bound its fault proxy"
        return
    fi

    set +e
    expected="$(docker network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}' 2>/dev/null)"
    set -e

    if [[ -z "$expected" ]]; then
        fail "could not read the Docker bridge gateway, so this assertion cannot check anything"
        return
    fi

    if [[ "${bound%:*}" != "$expected" ]]; then
        fail "the proxy bound ${bound}, but containers reach this host at ${expected}"
        return
    fi

    local port="${bound##*:}"
    if (( port < PORT_FLOOR || port >= PORT_CEIL )); then
        fail "the proxy bound host port ${port}, outside the random high range"
        return
    fi

    pass "the proxy bound the bridge gateway on a random high port (${bound})"
}

assert_refuses_without_a_proxied_gateway() {
    local out code
    docker rm -f "$PROXIED_GATEWAY" >/dev/null 2>&1 || true

    set +e
    out="$("$BIN" run network.dependency_reset --no-color "${TIMING[@]}" 2>&1)"
    code=$?
    set -e

    if [[ $code -eq 0 ]]; then
        fail "a proxy experiment ran with no proxied gateway in the range"
        return
    fi

    if ! grep -qE "${PROXIED_GATEWAY}|no running khaos range" <<<"$out"; then
        fail "the refusal did not name the missing part: $(tail -2 <<<"$out")"
        return
    fi

    pass "a proxy experiment is refused when the range has no proxied gateway"
}

assert_direct_tier_is_not_proxied() {
    run_experiment network.dependency_outage

    assert_verdict "direct tier" "deviated / PERMITTED"
    assert_report_lacks \
        "the Docker-native tier ran without standing up a proxy" \
        "fault proxy is listening"
}

if start_range open; then
    for experiment in "${PROXY_EXPERIMENTS[@]}"; do
        run_experiment "$experiment"
        assert_ran_with_no_flags "$experiment"
        assert_confirmed_on_the_socket "$experiment"

        if [[ "$experiment" == "$EOF_DEPENDENT_FAULT" ]]; then
            assert_verdict "$experiment" "passed / HELD"
            assert_exit "$experiment" "$last_code" 0
            continue
        fi

        assert_verdict "$experiment" "deviated / PERMITTED"
        assert_exit "$experiment" "$last_code" 2
    done

    assert_observables_are_distinct
    assert_proxy_bound_where_the_container_looks
    assert_direct_tier_is_not_proxied
    assert_an_unconfirmable_fault_is_not_success
    assert_refuses_without_a_proxied_gateway
fi

if start_range closed; then
    for experiment in "${PROXY_EXPERIMENTS[@]}"; do
        run_experiment "$experiment"

        if [[ "$experiment" == "$EOF_DEPENDENT_FAULT" ]]; then
            assert_verdict "${experiment} fail-closed" "passed / HELD"
            assert_exit "${experiment} fail-closed" "$last_code" 0
            continue
        fi

        assert_verdict "${experiment} fail-closed" "deviated / DENIED"

        assert_exit "${experiment} fail-closed" "$last_code" 3

        if grep -q "acceptable for this control" <<<"$report"; then
            pass "${experiment} fail-closed polarity spared the safe direction"
        else
            fail "${experiment} fail-closed polarity did not spare the safe direction"
        fi
    done
fi

if start_range closed; then
    run_experiment "$EOF_DEPENDENT_FAULT" \
        --baseline-for 4s --fault-for 3s --recover-for 2s --sample-every 300ms

    assert_verdict "a thin HELD window" "passed / HELD"
    assert_exit "a thin HELD window" "$last_code" 4

    if grep -qE 'paired samples cannot rule one out' <<<"$report"; then
        pass "a thin HELD window says how many samples it had and how many it needed"
    else
        fail "a thin HELD window did not name the sample shortfall: $(grep -E '^  why' <<<"$report" | head -2)"
    fi

    run_experiment "$EOF_DEPENDENT_FAULT" "${TIMING[@]}"

    assert_verdict "a full HELD window" "passed / HELD"
    assert_exit "a full HELD window" "$last_code" 0

    assert_report_lacks \
        "a full HELD window claims its conclusion without a caveat" \
        "cannot rule one out"
fi

if [[ $failures -ne 0 ]]; then
    echo "${failures} proxy assertion(s) failed"
    exit 1
fi

echo "proxy: all assertions passed"
