#!/usr/bin/env bash
# ©AngelaMos | 2026
# 05_access_password.sh
#
# Section 5.3-5.5 checks: Password policy and account lockout
#
# Implements controls 5.3.1, 5.4.1-5.4.3, and 5.5.1 for password
# strength and account security. Validates /etc/login.defs parameters:
# PASS_MAX_DAYS (1-365), PASS_MIN_DAYS (>=1), and PASS_WARN_AGE (>=7).
# Their values are read the way useradd reads them: the whole rest of
# the line counts, so "365 # days" is not a number and passwords never
# expire.
#
# PAM runs modules from top to bottom, so 5.3.1 and 5.5.1 check order
# as well as presence. A quality module (pam_pwquality or pam_cracklib)
# after pam_unix looks at a password that has already been saved.
# pam_faillock has to record a failure (authfail) after pam_unix has
# rejected the password and before pam_deny ends the stack, and has to
# refuse locked accounts, either before pam_unix (preauth) or after it
# (authsucc). pam_tally2 counts attempts before pam_unix.
#
# Connects to:
#   lib/registry.sh     - record_result for each control
#   lib/utils.sh        - range_error
#   checks/00_shared.sh - _require_readable

_pam_stack() {
    local type="$1"
    local file="$2"

    grep -Ei "^\s*-?${type}\s" "${SYSROOT}${file}" \
        | sed 's/#.*//' \
        | grep -oE 'pam_[[:alnum:]_]+\.so|preauth|authfail|authsucc' \
        | tr '\n' ' '
}

check_5_3_1() {
    local id="5.3.1"
    local status="$STATUS_PASS"
    local evidence=""
    local common_password="${SYSROOT}/etc/pam.d/common-password"

    _require_readable "$id" "/etc/pam.d/common-password" || return 0

    if [[ ! -f "$common_password" ]]; then
        status="$STATUS_SKIP"
        evidence="/etc/pam.d/common-password not found"
        record_result "$id" "$status" "$evidence"
        return
    fi

    local stack
    stack=$(_pam_stack "password" "/etc/pam.d/common-password") || true

    if [[ "${stack%%pam_unix.so*}" =~ pam_(pwquality|cracklib) ]]; then
        evidence="${BASH_REMATCH[0]} is configured in common-password"
    elif [[ "$stack" =~ pam_(pwquality|cracklib) ]]; then
        status="$STATUS_FAIL"
        evidence="${BASH_REMATCH[0]} runs after pam_unix in common-password (too late to reject a password)"
    else
        status="$STATUS_FAIL"
        evidence="No password quality module (pam_pwquality or pam_cracklib) in common-password"
    fi

    record_result "$id" "$status" "$evidence"
}

_login_defs_value() {
    awk -v param="$1" '
        $1 == param {
            sub(/^[[:space:]]*[^[:space:]]+[[:space:]"]*/, "")
            sub(/(".*|[[:space:]]+)$/, "")
            value = $0
        }
        END { print value }' "${SYSROOT}/etc/login.defs"
}

_check_login_defs_value() {
    local id="$1"
    local param="$2"
    local min="$3"
    local max="$4"
    local pass_desc="$5"

    local status="$STATUS_PASS"
    local evidence=""
    local login_defs="${SYSROOT}/etc/login.defs"

    _require_readable "$id" "/etc/login.defs" || return 0

    if [[ ! -f "$login_defs" ]]; then
        status="$STATUS_SKIP"
        evidence="/etc/login.defs not found"
        record_result "$id" "$status" "$evidence"
        return
    fi

    local value problem
    value=$(_login_defs_value "$param")
    problem=$(range_error "$value" "$min" "$max")

    if [[ -z "$value" ]]; then
        status="$STATUS_FAIL"
        evidence="${param} not set in /etc/login.defs"
    elif [[ -n "$problem" ]]; then
        status="$STATUS_FAIL"
        evidence="${param} = ${value} (${problem})"
    else
        evidence="${pass_desc} (${param} = ${value})"
    fi

    record_result "$id" "$status" "$evidence"
}

check_5_4_1() {
    _check_login_defs_value "5.4.1" "PASS_MAX_DAYS" 1 365 \
        "Password expiration is configured"
}

check_5_4_2() {
    _check_login_defs_value "5.4.2" "PASS_MIN_DAYS" 1 "" \
        "Minimum days between password changes is configured"
}

check_5_4_3() {
    _check_login_defs_value "5.4.3" "PASS_WARN_AGE" 7 "" \
        "Password expiration warning is configured"
}

check_5_5_1() {
    local id="5.5.1"
    local status="$STATUS_PASS"
    local evidence=""
    local common_auth="${SYSROOT}/etc/pam.d/common-auth"

    _require_readable "$id" "/etc/pam.d/common-auth" || return 0

    if [[ ! -f "$common_auth" ]]; then
        status="$STATUS_SKIP"
        evidence="/etc/pam.d/common-auth not found"
        record_result "$id" "$status" "$evidence"
        return
    fi

    local stack before_unix after_unix
    stack=$(_pam_stack "auth" "/etc/pam.d/common-auth") || true
    before_unix="${stack%%pam_unix.so*}"
    after_unix="${stack#"$before_unix"}"
    after_unix="${after_unix%%pam_deny.so*}"
    after_unix="${after_unix%%pam_permit.so*}"

    if [[ "$after_unix" == *"pam_faillock.so authfail"* ]] \
        && [[ "$before_unix" == *"pam_faillock.so preauth"* || "$after_unix" == *"pam_faillock.so authsucc"* ]]; then
        evidence="Account lockout configured via pam_faillock in common-auth"
    elif [[ "$before_unix" == *"pam_tally2.so"* ]]; then
        evidence="Account lockout configured via pam_tally2 in common-auth"
    elif [[ "$stack" == *"pam_faillock.so"* ]]; then
        status="$STATUS_FAIL"
        evidence="pam_faillock is misplaced in common-auth (expected preauth before pam_unix, authfail between pam_unix and pam_deny)"
    elif [[ "$stack" == *"pam_tally2.so"* ]]; then
        status="$STATUS_FAIL"
        evidence="pam_tally2 runs after pam_unix in common-auth (too late to count a wrong password)"
    else
        status="$STATUS_FAIL"
        evidence="No account lockout module (pam_faillock or pam_tally2) in common-auth"
    fi

    record_result "$id" "$status" "$evidence"
}
