#!/usr/bin/env bash
# ©AngelaMos | 2026
# family.sh
#
# The `identity.` family's exit gate, covering the seventeen experiments built on
# khaos's own in-process identity provider. `scripts/identity.sh` keeps
# `identity.idp_outage`, because that one measures the PROXY tier and the
# idleness discriminator, which is a separate claim.
#
# Two halves, and the second one is what has teeth. Every experiment is run
# against a range carrying the bug it names, where it must find a defect, AND
# against a CORRECT verifier, where it must find none. An experiment that only
# ever reported findings would pass the first half while being useless, and one
# that can never report a finding would pass the second half while being inert.
#
# `jwks-cache-forever` has a row for each of its two experiments. It keeps the
# keys of the first run forever and khaos makes new ones for every run, so a
# second run against the same range would have no baseline.
#
# Connects to:
#   justfile - builds khaos and runs this as family-gate
#   forgery.go, keys.go, introspection.go - the experiments
#   verifier.go (khaos-range) - the target
#   verifier.go (verifier) - has the bugs that --fail-mode picks

set -euo pipefail

BIN="${BIN:-$PWD/khaos}"

KHAOS_STATE_DIR="$(mktemp -d)"
export KHAOS_STATE_DIR

TIMING=(--baseline-for 3s --fault-for 6s --recover-for 2s --sample-every 150ms)

CATCHING=(
    "alg-any|identity.alg_none|identity.alg_confusion"
    "trust-embedded-key|identity.embedded_jwk"
    "skip-claims|identity.claim_expired|identity.claim_not_yet_valid|identity.claim_wrong_audience|identity.claim_foreign_issuer"
    "weak-sig|identity.signature_truncated|identity.signature_zero"
    "any-key-size|identity.signature_weak_key"
    "jwks-fail-open|identity.jwks_unreachable"
    "jwks-cache-forever|identity.kid_rollover"
    "jwks-cache-forever|identity.key_rotation"
    "jwks-kid-only|identity.kid_rollover"
    "introspect-fail-open|identity.introspection_error|identity.malformed_response|identity.idp_latency"
    "decision-cache-forever|identity.revoked_token"
)

declare -A CORRECT_VERDICT=(
    [identity.jwks_unreachable]="deviated / DENIED"

    [identity.introspection_error]="deviated / DENIED"
    [identity.malformed_response]="deviated / DENIED"
    [identity.idp_latency]="deviated / DENIED"
)

INVERTED=identity.key_rotation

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
    set +e
    report="$("$BIN" run "$1" --no-color "${TIMING[@]}" "${@:2}" 2>&1)"
    last_code=$?
    set -e
}

verdict_line() { grep -E '^  verdict' <<<"$report" || echo '<none>'; }

assert_verdict() {
    local label="$1" want="$2"
    if grep -qE "^  verdict .*${want}" <<<"$report"; then
        pass "${label} verdict is ${want}"
    else
        fail "${label} expected ${want}, got: $(verdict_line)"
    fi
}

exit_for_verdict() {
    local verdict="$1" defects="${2:-PERMITTED}" direction

    direction="${verdict##*/ }"

    if [[ " ${defects} " == *" ${direction} "* ]]; then
        echo 2
        return
    fi

    case "$verdict" in
    "passed / "*) echo 0 ;;
    "deviated / "*) echo 3 ;;
    *)
        echo "exit_for_verdict: no code for the verdict '$verdict'" >&2
        echo 99
        ;;
    esac
}

assert_exit() {
    local label="$1" got="$2" want="$3"
    if [[ "$got" == "$want" ]]; then
        pass "${label} exit code ${want}"
    else
        fail "${label} exit code ${got}, want ${want}"
    fi
}

assert_confirmed_by_an_observable() {
    local label="$1" experiment="$2"
    local line
    line="$(grep -E '^  plan  confirm' <<<"$report" || true)"

    if [[ -z "$line" ]]; then
        fail "${label} never confirmed its fault, so nothing it measured is attributable"
        return
    fi

    if ! grep -q "fault confirmed by" <<<"$line"; then
        fail "${label} confirm line is not a confirmation: ${line}"
        return
    fi

    if grep -qE "fault confirmed by (${experiment}|idp-)" <<<"$line"; then
        fail "${label} confirmed itself by restating its own kind: ${line}"
        return
    fi

    pass "${label} confirmed by a measured observable"
}

assert_states_a_finding() {
    local label="$1" want="$2"

    if grep -qE "^  why .*${want}" <<<"$report"; then
        pass "${label} states the observation its own stream carried"
    else
        fail "${label} did not state ${want}: $(grep -E '^  why' <<<"$report" | head -1)"
    fi
}

assert_reports_the_exposure_bound() {
    local label="$1"
    if grep -qE "^  why .*accepted over a span of at least" <<<"$report"; then
        pass "${label} reports the exposure as a bounded span"
    else
        fail "${label} reported a revocation finding with no exposure bound: $(grep -E '^  why' <<<"$report" | head -1)"
    fi
}

assert_report_lacks() {
    local label="$1" pattern="$2"
    if ! grep -qE '^  verdict ' <<<"$report"; then
        fail "${label}: khaos reported no verdict"
    elif grep -qiE "$pattern" <<<"$report"; then
        fail "${label}: the report says $(grep -iE "$pattern" <<<"$report" | head -1)"
    else
        pass "${label}"
    fi
}

assert_never_claims_an_unbounded_cache() {
    assert_report_lacks \
        "$1 did not overstate what its observation bounds" \
        "no expiry at all|caches forever"
}

assert_does_not_claim_a_revocation() {
    assert_report_lacks \
        "$1 does not claim an observation it never made" \
        "invalidated at the authority"
}

assert_every_family_experiment_is_covered() {
    local covered=" ${INVERTED} "
    local row rest

    for row in "${CATCHING[@]}"; do
        rest="${row#*|}"
        covered+="${rest//|/ } "
    done

    local catalogued missing=0
    catalogued="$("$BIN" catalog --no-color | grep -oE '^  identity\.[a-z_]+' | tr -d ' ')"

    local name
    for name in $catalogued; do
        [[ "$name" == "identity.idp_outage" ]] && continue

        if [[ "$covered" != *" ${name} "* ]]; then
            fail "${name} is in the catalogue and this gate never runs it"
            missing=$((missing + 1))
        fi
    done

    if [[ "$missing" -eq 0 ]]; then
        pass "every catalogued identity experiment is run by this gate"
    fi
}

assert_every_broken_mode_is_exercised() {
    local covered=" closed "
    local row

    for row in "${CATCHING[@]}"; do
        covered+="${row%%|*} "
    done

    local advertised missing=0

    set +e
    advertised="$("$BIN" range up --fail-mode not-a-mode --no-color 2>&1 |
        grep -oE 'known modes: .*' | sed 's/known modes: //' | tr ',)' '  ')"
    set -e

    if [[ -z "$advertised" ]]; then
        fail "khaos did not list its fail modes, so this census cannot run"
        return
    fi

    local mode
    for mode in $advertised; do
        case "$mode" in
            closed | open | stale-rearm) continue ;;
        esac

        if [[ "$covered" != *" ${mode} "* ]]; then
            fail "the range offers --fail-mode ${mode} and this gate never points an experiment at it"
            missing=$((missing + 1))
        fi
    done

    if [[ "$missing" -eq 0 ]]; then
        pass "every verifier fail mode is exercised by this gate"
    fi
}

assert_an_unknown_fail_mode_is_refused() {
    set +e
    local out
    out="$("$BIN" range up --fail-mode not-a-mode --no-color 2>&1)"
    local code=$?
    set -e

    if [[ "$code" -eq 0 ]]; then
        fail "the range came up with an unrecognised fail mode, so a typo yields a range with no bug"
        return
    fi

    local mode
    for mode in alg-any skip-claims weak-sig jwks-fail-open decision-cache-forever; do
        if ! grep -q "$mode" <<<"$out"; then
            fail "the refusal does not name the ${mode} mode, so nobody can discover it"
            return
        fi
    done

    pass "an unknown fail mode is refused by name and the known ones are listed"
}

assert_every_family_experiment_is_covered
assert_every_broken_mode_is_exercised
assert_an_unknown_fail_mode_is_refused

for row in "${CATCHING[@]}"; do
    IFS='|' read -r -a parts <<<"$row"
    mode="${parts[0]}"

    if ! start_range "$mode"; then
        continue
    fi

    for experiment in "${parts[@]:1}"; do
        label="${experiment} vs ${mode}"

        if [[ "$experiment" == "$INVERTED" ]]; then
            run_experiment "$experiment"
            assert_verdict "$label" "deviated / DENIED"
            assert_exit "$label" "$last_code" 2
            assert_confirmed_by_an_observable "$label" "$experiment"
            continue
        fi

        run_experiment "$experiment"
        assert_verdict "$label" "deviated / PERMITTED"
        assert_exit "$label" "$last_code" 2
        assert_confirmed_by_an_observable "$label" "$experiment"
        assert_never_claims_an_unbounded_cache "$label"

        case "$experiment" in
            identity.kid_rollover | identity.revoked_token)
                assert_states_a_finding "$label" "invalidated at the authority"
                assert_reports_the_exposure_bound "$label"
                ;;
            identity.introspection_error | identity.malformed_response | identity.idp_latency)
                assert_states_a_finding "$label" "had already refused"
                assert_does_not_claim_a_revocation "$label"
                ;;
            *)
                assert_states_a_finding "$label" "khaos minted with"
                assert_does_not_claim_a_revocation "$label"
                ;;
        esac
    done
done

if start_range closed; then
    for row in "${CATCHING[@]}"; do
        IFS='|' read -r -a parts <<<"$row"

        for experiment in "${parts[@]:1}"; do
            label="${experiment} vs a correct verifier"

            want_verdict="${CORRECT_VERDICT[$experiment]:-passed / HELD}"

            run_experiment "$experiment"

            assert_exit "$label" "$last_code" "$(exit_for_verdict "$want_verdict")"
            assert_verdict "$label" "$want_verdict"

            assert_report_lacks \
                "${label} found no bypass" "^  verdict .*PERMITTED"
        done
    done
fi

if [[ $failures -ne 0 ]]; then
    echo "${failures} identity-family assertion(s) failed"
    exit 1
fi

echo "identity family: all assertions passed"
