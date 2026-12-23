#!/usr/bin/env bash
# ©AngelaMos | 2026
# test_05_access_password.sh
#
# Tests for Section 5.3-5.5 password policy and account lockout checks
#
# Uses pass and fail fixture directories to verify PAM password quality
# module presence (5.3.1 pam_pwquality), login.defs PASS_MAX_DAYS
# (5.4.1 1-365), PASS_MIN_DAYS (5.4.2 >=1), PASS_WARN_AGE (5.4.3
# >=7), and account lockout via pam_faillock (5.5.1). Each test
# asserts the expected status and evidence substrings against fixture
# /etc/pam.d/common-password, /etc/login.defs, and /etc/pam.d/
# common-auth contents. Edited copies of the passing fixture cover PAM
# modules in the wrong order and login.defs values, whose expected
# verdicts follow what useradd stores for them. The printed fixes for
# 5.3.1 and 5.5.1 run against such a copy with stand-ins for apt-get and
# pam-auth-update.
#
# Connects to:
#   checks/05_access_password.sh - check functions under test
#   controls/registry_data.sh    - printed fixes for 5.3.1 and 5.5.1
#   tests/test_helpers.sh        - setup_test, setup_test_root,
#                                   write_root_file, stub_command,
#                                   assert_status,
#                                   assert_evidence_contains,
#                                   assert_control, assert_equals

test_5_3_1_pass() {
    CURRENT_TEST="test_5_3_1_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_5_3_1
    assert_status "5.3.1" "PASS"
    assert_evidence_contains "5.3.1" "pam_pwquality"
}

test_5_3_1_fail() {
    CURRENT_TEST="test_5_3_1_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_5_3_1
    assert_status "5.3.1" "FAIL"
    assert_evidence_contains "5.3.1" "No password quality module"
}

test_5_4_1_pass() {
    CURRENT_TEST="test_5_4_1_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_5_4_1
    assert_status "5.4.1" "PASS"
    assert_evidence_contains "5.4.1" "PASS_MAX_DAYS = 365"
}

test_5_4_1_fail() {
    CURRENT_TEST="test_5_4_1_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_5_4_1
    assert_status "5.4.1" "FAIL"
    assert_evidence_contains "5.4.1" "expected 365 or less"
}

test_5_4_2_pass() {
    CURRENT_TEST="test_5_4_2_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_5_4_2
    assert_status "5.4.2" "PASS"
    assert_evidence_contains "5.4.2" "PASS_MIN_DAYS = 1"
}

test_5_4_2_fail() {
    CURRENT_TEST="test_5_4_2_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_5_4_2
    assert_status "5.4.2" "FAIL"
    assert_evidence_contains "5.4.2" "expected 1 or more"
}

test_5_4_3_pass() {
    CURRENT_TEST="test_5_4_3_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_5_4_3
    assert_status "5.4.3" "PASS"
    assert_evidence_contains "5.4.3" "PASS_WARN_AGE = 7"
}

test_5_4_3_fail() {
    CURRENT_TEST="test_5_4_3_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_5_4_3
    assert_status "5.4.3" "FAIL"
    assert_evidence_contains "5.4.3" "expected 7 or more"
}

test_5_5_1_pass() {
    CURRENT_TEST="test_5_5_1_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_5_5_1
    assert_status "5.5.1" "PASS"
    assert_evidence_contains "5.5.1" "pam_faillock"
}

test_5_5_1_fail() {
    CURRENT_TEST="test_5_5_1_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_5_5_1
    assert_status "5.5.1" "FAIL"
    assert_evidence_contains "5.5.1" "No account lockout module"
}

_assert_pam_cases() {
    local label="$1" id="$2" file="$3"
    local expected name stack
    while IFS='|' read -r expected name stack; do
        CURRENT_TEST="${label} (${name})"
        write_root_file "$file" "$stack"
        assert_control "$id" "$expected"
    done
}

test_lockout_needs_faillock_around_pam_unix() {
    setup_test_root
    _assert_pam_cases "test_lockout_needs_faillock_around_pam_unix" "5.5.1" "/etc/pam.d/common-auth" <<'CASES'
PASS|pam-auth-update|auth requisite pam_faillock.so preauth\nauth [success=2 default=ignore] pam_unix.so nullok\nauth [default=die] pam_faillock.so authfail\nauth requisite pam_deny.so\nauth required pam_permit.so
PASS|sssd in between|auth requisite pam_faillock.so preauth silent\nauth [success=3 default=ignore] pam_unix.so\nauth [success=2 default=ignore] pam_sss.so use_first_pass\nauth [default=die] pam_faillock.so authfail\nauth requisite pam_deny.so\nauth required pam_permit.so
PASS|authsucc instead of preauth|auth [success=1 default=bad] pam_unix.so\nauth [default=die] pam_faillock.so authfail\nauth sufficient pam_faillock.so authsucc\nauth required pam_deny.so
PASS|module given by path|auth required /lib/security/pam_faillock.so preauth\nauth sufficient pam_unix.so\nauth [default=die] /lib/security/pam_faillock.so authfail
FAIL|appended at the end|auth [success=1 default=ignore] pam_unix.so nullok\nauth requisite pam_deny.so\nauth required pam_permit.so\nauth required pam_faillock.so preauth\nauth required pam_faillock.so authfail
FAIL|authfail after pam_deny|auth requisite pam_faillock.so preauth\nauth [success=1 default=ignore] pam_unix.so\nauth requisite pam_deny.so\nauth [default=die] pam_faillock.so authfail\nauth required pam_permit.so
FAIL|authfail before pam_unix|auth requisite pam_faillock.so preauth\nauth required pam_faillock.so authfail\nauth sufficient pam_unix.so
FAIL|preauth only|auth requisite pam_faillock.so preauth\nauth [success=1 default=ignore] pam_unix.so\nauth requisite pam_deny.so\nauth required pam_permit.so
FAIL|authfail only|auth [success=2 default=ignore] pam_unix.so\nauth [default=die] pam_faillock.so authfail\nauth requisite pam_deny.so\nauth required pam_permit.so
FAIL|authfail in a comment|auth requisite pam_faillock.so preauth\nauth sufficient pam_unix.so # then pam_faillock.so authfail
FAIL|commented out|#auth requisite pam_faillock.so preauth\nauth sufficient pam_unix.so\n#auth [default=die] pam_faillock.so authfail
PASS|pam_tally2 first|auth required pam_tally2.so deny=5\nauth sufficient pam_unix.so
FAIL|pam_tally2 last|auth sufficient pam_unix.so\nauth required pam_tally2.so deny=5
CASES
}

test_password_quality_module_must_run_before_pam_unix() {
    setup_test_root
    _assert_pam_cases "test_password_quality_module_must_run_before_pam_unix" "5.3.1" "/etc/pam.d/common-password" <<'CASES'
PASS|pam_pwquality first|password requisite pam_pwquality.so retry=3\npassword [success=1 default=ignore] pam_unix.so use_authtok\npassword requisite pam_deny.so
PASS|pam_cracklib first|password requisite pam_cracklib.so retry=3\npassword sufficient pam_unix.so use_authtok
FAIL|pam_pwquality appended|password [success=1 default=ignore] pam_unix.so\npassword requisite pam_deny.so\npassword required pam_permit.so\npassword requisite pam_pwquality.so retry=3
FAIL|only in a comment|password sufficient pam_unix.so # was pam_pwquality.so
CASES
}

test_misplaced_pam_modules_are_named_in_the_evidence() {
    CURRENT_TEST="test_misplaced_pam_modules_are_named_in_the_evidence"
    setup_test_root
    write_root_file "/etc/pam.d/common-auth" \
        "auth sufficient pam_unix.so\nauth required pam_faillock.so preauth\nauth required pam_faillock.so authfail"
    assert_control "5.5.1" "FAIL" "pam_faillock"

    write_root_file "/etc/pam.d/common-password" \
        "password sufficient pam_unix.so\npassword requisite pam_pwquality.so"
    assert_control "5.3.1" "FAIL" "pam_pwquality runs after pam_unix"
}

test_password_age_follows_what_useradd_stores() {
    local expected line
    setup_test_root

    while IFS='|' read -r expected line; do
        CURRENT_TEST="test_password_age_follows_what_useradd_stores (${line})"
        write_root_file "/etc/login.defs" "$line"
        assert_control "5.4.1" "$expected"
    done <<'CASES'
PASS|PASS_MAX_DAYS 1
PASS|\tPASS_MAX_DAYS\t90
PASS|PASS_MAX_DAYS "365"
PASS|PASS_MAX_DAYS 0365
PASS|PASS_MAX_DAYS 9999\nPASS_MAX_DAYS 90
FAIL|PASS_MAX_DAYS 90\nPASS_MAX_DAYS 9999
FAIL|PASS_MAX_DAYS 366
FAIL|PASS_MAX_DAYS -1
FAIL|PASS_MAX_DAYS 0
FAIL|PASS_MAX_DAYS 099
FAIL|PASS_MAX_DAYS 365 # days
FAIL|PASS_MAX_DAYS 365d
FAIL|PASS_MAX_DAYS never
FAIL|PASS_MAX_DAYS 36500000000000000000
FAIL|#PASS_MAX_DAYS 90
FAIL|PASS_MAX_DAYS
CASES
}

test_password_age_minimums_reject_words_and_negatives() {
    CURRENT_TEST="test_password_age_minimums_reject_words_and_negatives"
    setup_test_root
    write_root_file "/etc/login.defs" "PASS_MIN_DAYS -1\nPASS_WARN_AGE seven"
    assert_control "5.4.2" "FAIL" "expected 1 or more"
    assert_control "5.4.3" "FAIL" "PASS_WARN_AGE = seven"
}

test_printed_quality_fix_goes_through_pam_auth_update() {
    CURRENT_TEST="test_printed_quality_fix_goes_through_pam_auth_update"
    local before
    setup_test_root
    before=$(< "${TEST_ROOT}/etc/pam.d/common-password")
    # shellcheck disable=SC2016 # $* belongs to the generated stub
    stub_command apt-get 'echo "apt-get $*"'
    # shellcheck disable=SC2016 # $* belongs to the generated stub
    stub_command pam-auth-update 'echo "pam-auth-update $*"'

    assert_equals "commands" $'apt-get install -y libpam-pwquality\npam-auth-update --enable pwquality' \
        "$(eval "${CTRL_REMEDIATION[5.3.1]//\/etc\//${TEST_ROOT}/etc/}")"
    assert_equals "common-password" "$before" "$(< "${TEST_ROOT}/etc/pam.d/common-password")"
}

test_printed_lockout_fix_goes_through_pam_auth_update() {
    CURRENT_TEST="test_printed_lockout_fix_goes_through_pam_auth_update"
    local fix before
    setup_test_root
    mkdir -p "${TEST_ROOT}/usr/share/pam-configs"
    before=$(< "${TEST_ROOT}/etc/pam.d/common-auth")
    # shellcheck disable=SC2016 # $* belongs to the generated stub
    stub_command pam-auth-update 'echo "$*"'
    fix="${CTRL_REMEDIATION[5.5.1]//\/etc\//${TEST_ROOT}/etc/}"
    fix="${fix//\/usr\/share\//${TEST_ROOT}/usr/share/}"

    assert_equals "pam-auth-update arguments" "--enable faillock faillock_notify" "$(eval "$fix")"
    assert_equals "common-auth" "$before" "$(< "${TEST_ROOT}/etc/pam.d/common-auth")"
    assert_equals "authfail profile" "Priority: 0 [default=die] pam_faillock.so authfail" \
        "$(_profile_summary faillock)"
    assert_equals "preauth profile" \
        "Priority: 1024 requisite pam_faillock.so preauth required pam_faillock.so" \
        "$(_profile_summary faillock_notify)"
}

_profile_summary() {
    grep -hE '^Priority:|pam_faillock\.so' "${TEST_ROOT}/usr/share/pam-configs/$1" 2>/dev/null \
        | tr -s '[:space:]' ' ' | sed 's/ $//'
}
