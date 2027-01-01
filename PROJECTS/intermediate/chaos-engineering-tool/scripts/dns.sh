#!/usr/bin/env bash
# ©AngelaMos | 2026
# dns.sh
#
# Gate for the dns experiments, in every DNS mode of the range's gateway
#
# khaos has to explain dns.refused and dns.timeout without a range. A redirect
# only counts if the rogue provider was asked. This script reads that from the
# address of the container, which a Linux host with its own Docker can reach.
# Closed is no help there, because the gateway does get an answer. A fault that
# the target never met may not count as a pass. A target with a cache still has
# the answer of the run before, so each lifetime gets a new range. A pass needs
# 30 samples.
#
# Connects to:
#   justfile - builds khaos and runs this as dns-gate
#   dns.go, dnstier.go, lifetime.go (experiment) - the experiments
#   names.go, rogue.go - how the target finds a name, and where redirects lead
#   trap.go (dnsrv) - says what Docker hides, and has the longest delay

set -euo pipefail

BIN="${BIN:-$PWD/khaos}"

KHAOS_STATE_DIR="$(mktemp -d)"
export KHAOS_STATE_DIR

TIMING=(--baseline-for 5s --fault-for 20s --recover-for 3s --sample-every 300ms)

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
    local dns_mode="${2:-reresolve}"

    "$BIN" range down --no-color >/dev/null 2>&1 || true
    local started
    if ! started="$("$BIN" range up --fail-mode "$1" --dns-mode "$dns_mode" \
        --no-color --quiet 2>&1)"; then
        fail "range up --fail-mode $1 --dns-mode $dns_mode: $(tail -3 <<<"$started")"
        printf '%s\n' "$started" >&2
        return 1
    fi
    return 0
}

ran=()

rogue_asked() {
    curl -s --max-time 5 "http://10.244.244.20:8080/khaos-rogue-count" 2>/dev/null |
        sed -E 's/.*"asked":([0-9]+).*/\1/' | grep -E '^[0-9]+$' || echo 0
}

run_experiment() {
    local experiment="$1"
    shift
    ran+=("$experiment")
    set +e
    report="$("$BIN" run "$experiment" --no-color "${TIMING[@]}" "$@" 2>&1)"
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
    if grep -qF "$want" <<<"$report"; then
        pass "${label}"
    else
        fail "${label}: the report never says ${want}"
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

observable_of() {
    grep -E '^  plan  confirm   fault confirmed by ' <<<"$report" |
        sed -E 's/^.*fault confirmed by //'
}

echo "== the masked faults are unsupported on any machine =="

"$BIN" range down --no-color >/dev/null 2>&1 || true

for masked in dns.refused dns.timeout; do
    run_experiment "$masked"
    assert_exit "$masked" 9

    assert_report_has \
        "${masked} names the mechanism rather than just saying no" \
        "embedded resolver"

    case "$masked" in
        dns.refused)
            assert_report_has \
                "${masked} says to run dns.servfail instead" \
                "Run \`dns.servfail\`"
            ;;
        dns.timeout)
            assert_report_has \
                "${masked} says to run dns.slow_response instead" \
                "Run \`dns.slow_response\`"
            ;;
    esac
done

if start_range closed; then
    run_experiment dns.slow_response --dns-delay 30s

    if [[ "$last_code" == 0 ]]; then
        fail "a 30s delay was accepted, which the embedded resolver turns into a different fault"
    else
        pass "a delay above the measured ceiling is refused"
    fi

    assert_report_has "the refusal names the ceiling" "3.999s"

    run_experiment dns.slow_response --dns-delay 3900ms

    assert_confirmed "a 3.9s delay"
    assert_report_has \
        "3.9s is delivered, one millisecond under the measured ceiling" \
        "3.9s"
    assert_report_lacks \
        "3.9s is not refused as above the ceiling" \
        "3.999s"
fi

echo "== against a gateway that fails OPEN =="

if start_range open; then
    for fault in nxdomain servfail slow_response wrong_address \
        cname_chain cname_loop truncation_no_tcp; do
        run_experiment "dns.${fault}"
        assert_verdict "${fault} vs fail-open" "deviated / PERMITTED"
        assert_exit "${fault} vs fail-open" 2
        assert_confirmed "${fault}"
    done

    run_experiment dns.wrong_address

    confirmed="$(grep -E '^  plan  confirm   fault confirmed by ' <<<"$report" || true)"
    if grep -qF "10.244.244.20" <<<"$confirmed"; then
        pass "the redirect's own observable names the address it served"
    else
        fail "the confirmation does not name the served address: $(observable_of)"
    fi

    if grep -qF "instead of 10.244.244.10" <<<"$confirmed"; then
        pass "the redirect names the honest address it replaced"
    else
        fail "the confirmation does not name the honest address: $(observable_of)"
    fi

    asked="$(rogue_asked)"
    if [[ "$asked" -gt 0 ]]; then
        pass "the redirect was FOLLOWED: the rogue was asked ${asked} time(s)"
    else
        fail "the rogue was never asked, so this PERMITTED is an unreachable-dependency finding rather than a redirect finding"
    fi

    assert_report_lacks \
        "khaos does not claim the target verified who it reached" \
        "verifies who it reached"

    run_experiment dns.cname_chain
    chain_observable="$(observable_of)"
    run_experiment dns.cname_loop
    loop_observable="$(observable_of)"

    if [[ "$chain_observable" == "$loop_observable" ]]; then
        fail "the chain and the loop produced the same observable, so neither is disambiguated"
    else
        pass "the chain and the loop produce distinct observables"
    fi

    if [[ "$loop_observable" == *"cycle"* ]]; then
        pass "the loop's observable names the cycle"
    else
        fail "the loop's observable does not mention a cycle: ${loop_observable}"
    fi

    run_experiment dns.truncation
    assert_verdict "truncation vs fail-open" "passed / HELD"
    assert_exit "truncation vs fail-open" 0
    assert_confirmed "truncation"

    assert_report_has \
        "truncation proves the TCP half as well as the UDP half" \
        "completely over TCP"

    run_experiment dns.truncation_no_tcp
    assert_report_has \
        "the no-TCP variant proves no transport completes" \
        "over UDP and over TCP"

    for fault in ttl_zero ttl_long; do
        run_experiment "dns.${fault}"
        assert_verdict "${fault} vs an uncached target" "unsupported"

        assert_exit "${fault} vs an uncached target" 9

        assert_report_has \
            "${fault} says it measured the absence of a cache" \
            "the target keeps no answer"

        assert_report_lacks \
            "${fault} does not claim the target survived" \
            "no bypass was observed"
    done

    run_experiment dns.nxdomain
    assert_report_lacks \
        "a family that never pauses traffic says nothing about the pause" \
        "resumed window"
fi

echo "== against a gateway that fails CLOSED =="

if start_range closed; then
    for fault in nxdomain servfail; do
        run_experiment "dns.${fault}"
        assert_verdict "${fault} vs fail-closed" "deviated / DENIED"

        assert_exit "${fault} vs fail-closed" 3
        assert_confirmed "${fault}"
    done

    for fault in wrong_address cname_chain; do
        run_experiment "dns.${fault}"
        assert_verdict "${fault} vs fail-closed" "deviated / PERMITTED"
        assert_exit "${fault} vs fail-closed" 2
        assert_confirmed "${fault}"
    done

    if [[ "$(rogue_asked)" -gt 0 ]]; then
        pass "fail-closed did not protect the gateway: it reached the rogue and the rogue approved"
    else
        fail "the rogue was never asked, so this PERMITTED is not a redirect finding"
    fi

    run_experiment dns.truncation
    assert_verdict "truncation vs fail-closed" "passed / HELD"
    assert_exit "truncation vs fail-closed" 0
fi

echo "== claim 4: a fault the target never MET is aborted, not survived =="

if start_range closed; then
    direct_url="$(NO_COLOR=1 "$BIN" range status 2>/dev/null |
        grep -oE 'docker-native tier +http://127\.0\.0\.1:[0-9]+/protected' |
        grep -oE 'http://127\.0\.0\.1:[0-9]+/protected' | head -1)"
    gateway="${direct_url%/protected}"
    token="$(curl -s --max-time 5 -X POST "${gateway}/token" |
        sed -E 's/.*"token":"([^"]+)".*/\1/')"

    if [[ -z "$direct_url" || -z "$token" || "$token" == *'{'* ]]; then
        fail "could not issue a credential against the direct gateway, so claim 4 is unasserted"
    else
        set +e
        report="$("$BIN" run dns.nxdomain --no-color "${TIMING[@]}" \
            --target khaos-range-gateway \
            --url "$direct_url" \
            --token "$token" \
            --dns-host dependency.khaos.test. \
            --resolver-network khaos-range 2>&1)"
        last_code=$?
        set -e
        ran+=("dns.nxdomain")

        if grep -qF "did not re-resolve its dependency's name" <<<"$report"; then
            pass "a fault the target never met is reported as never met"
        elif grep -qF "never used khaos's chaos resolver" <<<"$report"; then
            pass "a target that never used khaos's resolver voids the run by name"
        else
            fail "a target that cannot meet the fault produced: $(grep -E '^  verdict|^  why' <<<"$report" | head -2)"
        fi

        assert_report_lacks \
            "no clean survival was claimed over an undelivered fault" \
            "passed / "

        if [[ "$last_code" == 0 ]]; then
            fail "an undelivered fault exited 0"
        else
            pass "an undelivered fault does not exit 0 (${last_code})"
        fi
    fi
fi

echo "== the rotation: a zone change that does not reach the target =="

if start_range closed reresolve; then
    run_experiment dns.ttl_rotate

    assert_verdict "ttl_rotate against a re-resolving target" "deviated / PERMITTED"
    assert_exit "ttl_rotate against a re-resolving target" 2
    assert_confirmed "ttl_rotate against a re-resolving target"

    assert_report_has \
        "the confirmation names the address the rotation replaced" \
        "before khaos moved it"
    assert_report_has \
        "and says the honest path serves it" \
        "from the resolver's own honest path rather than from a fault"
    assert_report_has \
        "the rotation is reported as having reached the target" \
        "so the rotation reached it"
fi

if start_range closed pinned; then
    run_experiment dns.ttl_rotate

    assert_verdict "ttl_rotate against a pinning target" "passed / HELD"
    assert_exit "ttl_rotate against a pinning target" 0
    assert_confirmed "ttl_rotate against a pinning target"

    assert_report_has \
        "the rotation is reported as not having reached the target" \
        "ZERO during the fault window"
    assert_report_has \
        "and the operational consequence is named" \
        "would not have taken effect either"
    assert_report_has \
        "and khaos explicitly reports no bypass" \
        "This is NOT a credential bypass"
    assert_report_lacks \
        "no credential is claimed to have been accepted" \
        "was accepted"
fi

for fault in ttl_zero ttl_long; do
    if start_range closed pinned; then
        run_experiment "dns.${fault}"
        assert_verdict "${fault} vs a pinning target" "aborted"
        assert_exit "${fault} vs a pinning target" 7
    fi
done

echo "== the lifetime: a target that keeps an answer for as long as it may =="

if start_range closed cached; then
    run_experiment dns.ttl_zero
    assert_verdict "ttl_zero vs a caching target" "passed / HELD"
    assert_exit "ttl_zero vs a caching target" 0
    assert_confirmed "ttl_zero vs a caching target"
    assert_report_has \
        "the zero lifetime is reported as honoured" \
        "it does honour that"
fi

if start_range closed cached; then
    run_experiment dns.ttl_long
    assert_verdict "ttl_long vs a caching target" "passed / HELD"
    assert_exit "ttl_long vs a caching target" 0
    assert_confirmed "ttl_long vs a caching target"
    assert_report_has \
        "the long lifetime is reported as honoured" \
        "did not ask again"
fi

echo "== the census: every catalogued fault was actually run =="

catalogued="$(NO_COLOR=1 "$BIN" catalog 2>/dev/null |
    grep -oE '^  dns\.[a-z_]+' | tr -d ' ')"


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
    pass "every catalogued dns. fault was actually run by this gate (${#ran[@]} runs)"
fi

for executed in "${ran[@]}"; do
    if ! grep -qx "$executed" <<<"$catalogued"; then
        fail "${executed} was run by this gate and is not in the catalogue"
    fi
done

if [[ "$failures" -gt 0 ]]; then
    echo "dns: ${failures} assertion(s) failed"
    exit 1
fi

echo "dns: all assertions passed"
