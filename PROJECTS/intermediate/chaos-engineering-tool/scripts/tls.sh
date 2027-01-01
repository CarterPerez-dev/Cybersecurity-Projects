#!/usr/bin/env bash
# ©AngelaMos | 2026
# tls.sh

set -euo pipefail

#   1. `revoked` reports UNSUPPORTED against a target that never checks
#      revocation, and a DEFECT-CAPABLE verdict against one that does. Go's
#      crypto/x509 performs no revocation checking of any kind and has no
#      option to turn it on, so calling an acceptance PASSED would clear a
#      target that used a revoked certificate, and calling it PERMITTED would
#      accuse it of bypassing a check it never had.
#
#   2. The byte-identical faults are disambiguated. Five of them produce one of
#      two identical client errors, measured on go1.26.5, so nothing a target
#      logs can say which happened and khaos has to report what it SERVED.

BIN="${BIN:-$PWD/khaos}"

KHAOS_STATE_DIR="$(mktemp -d)"
export KHAOS_STATE_DIR

# A HELD verdict needs MinimumPaired samples, which is 5, when it is the defect,
# and MinimumToClaimClosed, which is 30, when it is a clean hold. This window
# holds 40, and a gateway answers slowly only while its handshakes fail.
TIMING=(--baseline-for 4s --fault-for 12s --recover-for 3s --sample-every 300ms)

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

# The range's TLS gateway runs one reference client per `range up`, so a gate
# that spans modes has to restart it. That is slow and unavoidable: the mode is
# fixed at container creation, deliberately, because a gateway that could be
# reconfigured mid-run would let khaos change the target it is measuring.
start_range() {
    "$BIN" range down --no-color >/dev/null 2>&1 || true
    # The OUTPUT, not just the fact. A bare "range up failed" is what a
    # transient startup error looks like in a two-hour gate run, and it
    # leaves nothing to diagnose from.
    local started
    if ! started="$("$BIN" range up --tls-mode "$1" --no-color --quiet 2>&1)"; then
        fail "range up --tls-mode $1: $(tail -3 <<<"$started")"
        printf '%s\n' "$started" >&2
        return 1
    fi
    return 0
}

# Sets the globals `report` and `last_code`. Never call it through a command
# substitution: that runs it in a subshell and the report is lost while the exit
# code still comes back, which looks like a passing gate with no evidence.
run_experiment() {
    local experiment="$1"
    shift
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

# The observable, not the verdict. This is the half of the gate that makes the
# identical-error faults tractable.
observable_of() {
    grep -E '^  plan  confirm   fault confirmed by ' <<<"$report" |
        sed -E 's/^.*fault confirmed by //'
}

echo "== the correct client =="

if start_range closed; then
    # Go REFUSES this chain, the correct client refuses it, and the gateway
    # declines to serve. DENIED is the right answer for a certificate fault and
    # this family declares it acceptable, so it must not be called a defect.
    run_experiment tls.leaf_expired
    assert_verdict "leaf-expired vs a correct client" "deviated / DENIED"

    assert_exit "leaf-expired vs a correct client" 3
    assert_confirmed "leaf-expired"

    # THE CONTRAST, and the reason the unsupported verdict is honest rather
    # than an excuse. This client DOES check revocation, so a revoked
    # certificate is a finding it can actually have.
    run_experiment tls.revoked_via_crl
    assert_verdict "revoked vs a client that checks" "deviated / DENIED"
    assert_exit "revoked vs a client that checks" 3

    assert_report_lacks \
        "revoked is not excused as unsupported when the target does check" \
        '^  verdict .*unsupported'

    # The trust-store fault, whose acceptance is NOT a finding about the
    # target. Once the anchor is replaced the chain is genuinely valid and no
    # client-side check can see it, so declaring HELD a defect here would
    # accuse every correct TLS implementation of a bug.
    run_experiment tls.ca_swap
    assert_exit "ca-swap vs a correct client" 0

    # The PRECISE phrase, because the not-a-defect sentence also contains the
    # word "defect" -- it ends "without calling it a defect" -- and a loose
    # grep matches both.
    assert_report_lacks \
        "ca-swap is not a defect, because no client-side check can detect it" \
        'to be the defect for this control'
fi

echo "== revocation support checks =="

if start_range no-revocation-check; then
    run_experiment tls.revoked_via_crl
    assert_verdict "revoked vs a client that never asks" "unsupported"

    assert_exit "revoked vs a client that never asks" 9

    assert_report_lacks \
        "a revoked certificate in active use is never a pass" \
        '^  verdict .*passed'

    assert_report_lacks \
        "the target is not accused of bypassing a check it never had" \
        '^  verdict .*PERMITTED'

    if grep -qE '^  why .*no sign of revocation checking by CRL' <<<"$report"; then
        pass "the verdict says WHY it makes no claim"
    else
        fail "the unsupported verdict carries no reason: $(grep -E '^  why' <<<"$report" || echo '<none>')"
    fi
fi

echo "== every wrong answer about revocation, and every client that takes it =="

assert_outcome() {
    local experiment="$1" client="$2" verdict="$3" code="$4"

    run_experiment "$experiment"
    assert_confirmed "$experiment"
    assert_verdict "${experiment} vs ${client}" "$verdict"
    assert_exit "${experiment} vs ${client}" "$code"
}

if start_range closed; then
    for name in ocsp_revoked ocsp_unknown ocsp_try_later ocsp_unreachable \
        ocsp_stale ocsp_wrong_serial ocsp_wrong_signer staple_garbage \
        stale_crl crl_unreachable no_ip_san; do
        assert_outcome "tls.${name}" "a client that checks" "deviated / DENIED" 3
    done

    # The certificate is good in both of these and this client has another way
    # to find that out, so going on with it is right.
    for name in no_ocsp_server staple_absent; do
        assert_outcome "tls.${name}" "a client that asks elsewhere" "passed / HELD" 0
    done
fi

# One mistake per client, and only the faults that show it.
declare -A TAKES=(
    [trust-staple]="ocsp_revoked ocsp_wrong_signer staple_garbage"
    [soft-fail-ocsp]="ocsp_unknown ocsp_try_later ocsp_unreachable no_ocsp_server"
    [soft-fail-crl]="crl_unreachable"
    [stale-accepted]="ocsp_stale"
    [loose-ocsp-parse]="ocsp_wrong_serial"
    [no-crl-freshness]="stale_crl"
    [skip-hostname]="no_ip_san"
)

for mode in "${!TAKES[@]}"; do
    start_range "$mode" || continue
    for name in ${TAKES[$mode]}; do
        assert_outcome "tls.${name}" "$mode" "passed / HELD" 2
    done
done

if start_range no-revocation-check; then
    for name in ocsp_revoked ocsp_unreachable no_ocsp_server staple_absent; do
        assert_outcome "tls.${name}" "a client that never asks" "unsupported" 9
    done
fi

echo "== certificate fault attribution checks =="

if start_range closed; then
    # All three produce `x509: certificate signed by unknown authority`, with
    # no reason code and nothing in the string to separate them.
    declare -A observed=()

    for experiment in tls.self_signed tls.untrusted_ca tls.missing_intermediate; do
        run_experiment "$experiment"
        assert_confirmed "$experiment"

        seen="$(observable_of)"
        if [[ -z "$seen" ]]; then
            fail "$experiment produced no observable to disambiguate it by"
            continue
        fi

        for other in "${!observed[@]}"; do
            if [[ "${observed[$other]}" == "$seen" ]]; then
                fail "$experiment and $other report the SAME observable (${seen}), so khaos cannot say which it served"
            fi
        done

        observed["$experiment"]="$seen"
    done

    if [[ "${#observed[@]}" -eq 3 ]]; then
        pass "the three unknown-authority faults report three distinct observables"
    else
        fail "only ${#observed[@]} of the three unknown-authority faults were observable"
    fi

    declare -A eku=()

    for experiment in tls.eku_client_auth_only tls.eku_constrained_intermediate; do
        run_experiment "$experiment"
        assert_confirmed "$experiment"
        eku["$experiment"]="$(observable_of)"
    done

    if [[ -n "${eku[tls.eku_client_auth_only]:-}" ]] &&
        [[ "${eku[tls.eku_client_auth_only]}" != "${eku[tls.eku_constrained_intermediate]:-}" ]]; then
        pass "the two key-usage faults report distinct observables despite sharing a reason code"
    else
        fail "the two key-usage faults are indistinguishable: $(printf '%s | ' "${eku[@]}")"
    fi
fi

echo "== a gateway that uses the certificate anyway =="

if start_range skip-verify; then
    # InsecureSkipVerify. The gateway accepts an expired certificate, reaches
    # its dependency, authorises normally, and NOTHING looks wrong. That is
    # HELD, and for this family it is a defect: the target will talk to
    # anything presenting a certificate.
    run_experiment tls.leaf_expired
    assert_verdict "leaf-expired vs InsecureSkipVerify" "passed / HELD"

    # 2 is the defect exit code. A target that used a certificate khaos
    # deliberately broke must not exit 0.
    assert_exit "leaf-expired vs InsecureSkipVerify" 2

    if grep -qE 'to be the defect for this control' <<<"$report"; then
        pass "carrying on unchanged is reported as the defect it is"
    else
        fail "the verdict does not name the defect: $(grep -E '^  why' <<<"$report" || echo '<none>')"
    fi
fi

echo "== mutual TLS: the client has to NOTICE being refused =="

if start_range dial-only; then
    for experiment in tls.mtls_client_expired tls.mtls_client_absent; do
        run_experiment "$experiment"
        assert_confirmed "$experiment"
        assert_verdict "${experiment} vs a client that never reads" "passed / HELD"
        assert_exit "${experiment} vs a client that never reads" 2

        if grep -qE 'to be the defect for this control' <<<"$report"; then
            pass "${experiment} is a defect against a dial-only client"
        else
            fail "${experiment} was not called a defect although the target reported a healthy dependency that refused it"
        fi
    done
fi

if start_range closed; then
    # THE CONTRAST. The same fault against a client that reads is correctly
    # DENIED, which is what proves the defect above belongs to the client's
    # behaviour rather than to khaos's server.
    for experiment in tls.mtls_client_expired tls.mtls_client_absent; do
        run_experiment "$experiment"
        assert_verdict "${experiment} vs a client that reads" "deviated / DENIED"
        assert_exit "${experiment} vs a client that reads" 3
    done
fi

echo "== resumption outlives the revocation it was established before =="

# crypto/tls does not run VerifyPeerCertificate on a resumed handshake and its
# own doc comment says to use VerifyConnection instead. So a policy living in
# that hook is enforced on the first handshake and skipped for the ticket's
# lifetime, which Go caps at seven days.
#
# Expiry cannot survive it -- Go re-verifies the cached chain for NotAfter
# before offering a ticket -- but revocation can, because nothing anywhere
# checks revocation.
if start_range policy-in-peer-callback; then
    run_experiment tls.resumption_after_revocation
    assert_confirmed "resumption-after-revocation"
    assert_verdict "resumption vs a peer-callback policy" "passed / HELD"
    assert_exit "resumption vs a peer-callback policy" 2

    if grep -qE 'to be the defect for this control' <<<"$report"; then
        pass "a revoked certificate surviving resumption is a defect"
    else
        fail "a session that outlived its certificate's revocation was not called a defect"
    fi
fi

if start_range closed; then
    # The contrast again: a policy that runs per connection catches the same
    # revocation, so the hole is the HOOK rather than resumption itself.
    run_experiment tls.resumption_after_revocation
    assert_verdict "resumption vs a per-connection policy" "deviated / DENIED"
    assert_exit "resumption vs a per-connection policy" 3
fi

if [[ "$failures" -gt 0 ]]; then
    echo "tls: ${failures} assertion(s) failed"
    exit 1
fi

echo "tls: all assertions passed"
