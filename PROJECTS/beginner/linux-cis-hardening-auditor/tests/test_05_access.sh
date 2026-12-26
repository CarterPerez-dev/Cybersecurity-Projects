#!/usr/bin/env bash
# ©AngelaMos | 2026
# test_05_access.sh
#
# Tests for Section 5 (Access) cron and SSH hardening checks
#
# Uses pass and fail fixture directories to verify sshd_config
# parsing for LogLevel (5.2.4), MaxAuthTries (5.2.6), X11Forwarding
# (5.2.5), IgnoreRhosts (5.2.7), PermitRootLogin (5.2.8),
# PermitEmptyPasswords (5.2.9), and weak cipher rejection (5.2.11).
# Each test asserts the expected status and evidence substrings
# against fixture sshd_config files containing compliant and
# non-compliant directive values. Edited copies of the passing fixture
# hold configurations whose effective value was taken from sshd -T:
# repeated keywords, Match blocks, Include files, quoting, algorithm
# list prefixes, and time suffixes. The cron control (5.1.1) runs
# against a unit link and against a stand-in for systemctl.
#
# Connects to:
#   checks/05_access.sh  - check functions under test
#   tests/test_helpers.sh - setup_test, setup_test_root,
#                            write_root_file, stub_command, stub_output,
#                            assert_status, assert_evidence_contains,
#                            assert_control, assert_both_fixtures,
#                            assert_equals

test_5_2_4_pass() {
    CURRENT_TEST="test_5_2_4_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_5_2_4
    assert_status "5.2.4" "PASS"
    assert_evidence_contains "5.2.4" "LogLevel"
}

test_5_2_4_fail() {
    CURRENT_TEST="test_5_2_4_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_5_2_4
    assert_status "5.2.4" "FAIL"
    assert_evidence_contains "5.2.4" "QUIET"
}

test_5_2_6_pass() {
    CURRENT_TEST="test_5_2_6_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_5_2_6
    assert_status "5.2.6" "PASS"
    assert_evidence_contains "5.2.6" "MaxAuthTries = 4"
}

test_5_2_6_fail() {
    CURRENT_TEST="test_5_2_6_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_5_2_6
    assert_status "5.2.6" "FAIL"
    assert_evidence_contains "5.2.6" "expected 4 or less"
}

test_5_2_8_pass() {
    CURRENT_TEST="test_5_2_8_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_5_2_8
    assert_status "5.2.8" "PASS"
    assert_evidence_contains "5.2.8" "root login is disabled"
}

test_5_2_8_fail() {
    CURRENT_TEST="test_5_2_8_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_5_2_8
    assert_status "5.2.8" "FAIL"
    assert_evidence_contains "5.2.8" "expected no"
}

test_5_2_9_pass() {
    CURRENT_TEST="test_5_2_9_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_5_2_9
    assert_status "5.2.9" "PASS"
    assert_evidence_contains "5.2.9" "empty passwords are disabled"
}

test_5_2_9_fail() {
    CURRENT_TEST="test_5_2_9_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_5_2_9
    assert_status "5.2.9" "FAIL"
    assert_evidence_contains "5.2.9" "expected no"
}

test_5_2_11_pass() {
    CURRENT_TEST="test_5_2_11_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_5_2_11
    assert_status "5.2.11" "PASS"
    assert_evidence_contains "5.2.11" "strong SSH ciphers"
}

test_5_2_11_fail() {
    CURRENT_TEST="test_5_2_11_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_5_2_11
    assert_status "5.2.11" "FAIL"
    assert_evidence_contains "5.2.11" "Weak SSH ciphers"
}

test_5_2_5_pass() {
    CURRENT_TEST="test_5_2_5_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_5_2_5
    assert_status "5.2.5" "PASS"
    assert_evidence_contains "5.2.5" "X11Forwarding is disabled"
}

test_5_2_5_fail() {
    CURRENT_TEST="test_5_2_5_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_5_2_5
    assert_status "5.2.5" "FAIL"
    assert_evidence_contains "5.2.5" "expected no"
}

test_5_2_7_pass() {
    CURRENT_TEST="test_5_2_7_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_5_2_7
    assert_status "5.2.7" "PASS"
    assert_evidence_contains "5.2.7" "IgnoreRhosts = yes"
}

test_5_2_7_fail() {
    CURRENT_TEST="test_5_2_7_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_5_2_7
    assert_status "5.2.7" "FAIL"
    assert_evidence_contains "5.2.7" "expected yes"
}

test_access_controls_on_both_fixtures() {
    assert_both_fixtures "test_access_controls_on_both_fixtures" <<'CASES'
5.1.1|cron daemon is enabled|not enabled
5.2.2|AllowUsers|No SSH access restrictions
5.2.10|user environment processing is disabled|PermitUserEnvironment = yes (expected no)
5.2.12|Only strong SSH MACs|hmac-md5
5.2.13|Only strong SSH key exchange algorithms|diffie-hellman-group1-sha1
5.2.14|LoginGraceTime = 60|LoginGraceTime = 300 (expected 60 or less)
CASES
}

_assert_sshd_cases() {
    local label="$1"
    local id expected config
    while IFS='|' read -r id expected config; do
        CURRENT_TEST="${label} (${config})"
        write_root_file "/etc/ssh/sshd_config" "$config"
        assert_control "$id" "$expected"
    done
}

test_sshd_first_value_wins_and_match_blocks_are_conditional() {
    setup_test_root
    _assert_sshd_cases "test_sshd_first_value_wins_and_match_blocks_are_conditional" <<'CASES'
5.2.8|FAIL|PermitRootLogin yes\nPermitRootLogin no
5.2.8|PASS|PermitRootLogin no\nPermitRootLogin yes
5.2.5|FAIL|X11Forwarding yes\nMatch User git\n  X11Forwarding no
5.2.5|PASS|X11Forwarding no\nMatch User git\n  X11Forwarding yes
5.2.2|FAIL|Match Address 10.0.0.0/8\n  AllowUsers alice
5.2.8|PASS|Match User git\n  PermitRootLogin yes\nMatch all\n  PermitRootLogin no
5.2.8|PASS|Match "All" # everyone\nPermitRootLogin no
5.2.8|PASS|PermitRootLogin no\nMatch User git
CASES
}

test_sshd_match_all_overrides_global_values() {
    setup_test_root
    write_root_file "/etc/ssh/sshd_config.d/all.conf" "Match all\nPermitRootLogin yes"
    write_root_file "/etc/ssh/sshd_config.d/plain.conf" "PermitRootLogin yes"
    _assert_sshd_cases "test_sshd_match_all_overrides_global_values" <<'CASES'
5.2.8|FAIL|PermitRootLogin no\nMatch all\n  PermitRootLogin yes
5.2.8|PASS|PermitRootLogin yes\nMatch User git\n  X11Forwarding no\nMatch all\n  PermitRootLogin no
5.2.8|PASS|PermitRootLogin yes\nMatch all\n  PermitRootLogin no\n  PermitRootLogin yes
5.2.8|FAIL|PermitRootLogin no\nInclude sshd_config.d/all.conf
5.2.8|FAIL|PermitRootLogin no\nMatch all\nInclude sshd_config.d/plain.conf
5.2.8|PASS|PermitRootLogin no\nInclude sshd_config.d/plain.conf
5.2.14|FAIL|LoginGraceTime 120\nMatch all\n  LoginGraceTime 30
5.2.11|FAIL|Ciphers aes256-cbc\nMatch all\n  Ciphers aes256-ctr
CASES
}

test_sshd_accepts_every_spelling_of_a_setting() {
    setup_test_root
    _assert_sshd_cases "test_sshd_accepts_every_spelling_of_a_setting" <<'CASES'
5.2.9|FAIL|PermitEmptyPasswords=yes
5.2.8|PASS|PermitRootLogin = no
5.2.8|PASS|PermitRootLogin "no"
5.2.8|PASS|"PermitRootLogin" 'no'
5.2.8|PASS|\tpermitrootlogin\tNO # administrators use sudo
5.2.8|PASS|PermitRootLogin no\r
5.2.8|FAIL|#PermitRootLogin no
5.2.2|PASS|AllowUsers=alice
5.2.2|PASS|DenyGroups guests
5.2.2|FAIL|#AllowUsers alice
CASES
}

test_sshd_unset_values_use_the_built_in_default() {
    setup_test_root
    _assert_sshd_cases "test_sshd_unset_values_use_the_built_in_default" <<'CASES'
5.2.4|PASS|Port 22
5.2.5|PASS|Port 22
5.2.6|FAIL|Port 22
5.2.7|PASS|Port 22
5.2.8|FAIL|Port 22
5.2.9|PASS|Port 22
5.2.10|PASS|Port 22
5.2.11|WARN|Port 22
5.2.14|FAIL|Port 22
CASES
}

test_sshd_include_files_are_read_in_place() {
    CURRENT_TEST="test_sshd_include_files_are_read_in_place"
    local drop_in="/etc/ssh/sshd_config.d"
    setup_test_root
    write_root_file "/etc/ssh/sshd_config" \
        "Include ${drop_in}/*.conf\nPermitRootLogin no\nPermitEmptyPasswords no"
    write_root_file "${drop_in}/50-cloud.conf" "PermitRootLogin yes\nPermitEmptyPasswords yes"
    assert_control "5.2.8" "FAIL" "PermitRootLogin = yes"
    assert_control "5.2.9" "FAIL" "PermitEmptyPasswords = yes"

    write_root_file "/etc/ssh/sshd_config" "Include sshd_config.d/50-cloud.conf\n#PermitRootLogin prohibit-password"
    write_root_file "${drop_in}/50-cloud.conf" "PermitRootLogin no\nAllowUsers alice"
    assert_control "5.2.8" "PASS"
    assert_control "5.2.2" "PASS" "AllowUsers"
}

test_sshd_config_may_end_without_a_newline() {
    CURRENT_TEST="test_sshd_config_may_end_without_a_newline"
    setup_test_root
    printf 'PermitRootLogin no' > "${TEST_ROOT}/etc/ssh/sshd_config"
    assert_control "5.2.8" "PASS"
}

test_sshd_config_is_skipped_when_a_file_is_unreadable() {
    CURRENT_TEST="test_sshd_config_is_skipped_when_a_file_is_unreadable"
    (( EUID != 0 )) || return 0
    setup_test_root
    write_root_file "/etc/ssh/sshd_config" "Include sshd_config.d/*.conf\nPermitRootLogin no"
    write_root_file "/etc/ssh/sshd_config.d/50-cloud.conf" "PermitRootLogin yes"
    chmod 000 "${TEST_ROOT}/etc/ssh/sshd_config.d/50-cloud.conf"
    assert_control "5.2.8" "SKIP" "could not be read"

    chmod 000 "${TEST_ROOT}/etc/ssh/sshd_config"
    assert_control "5.2.8" "SKIP" "could not be read"
    assert_control "5.2.2" "SKIP" "could not be read"
}

test_sshd_include_files_are_read_in_byte_order() {
    CURRENT_TEST="test_sshd_include_files_are_read_in_byte_order"
    local LC_ALL
    LC_ALL=$(locale -a 2>/dev/null | awk '/^en_US\.utf/ && !found++')
    setup_test_root
    write_root_file "/etc/ssh/sshd_config" "Include /etc/ssh/sshd_config.d/*.conf"
    write_root_file "/etc/ssh/sshd_config.d/Zeta.conf" "PermitRootLogin no"
    write_root_file "/etc/ssh/sshd_config.d/alpha.conf" "PermitRootLogin yes"
    assert_control "5.2.8" "PASS"
}

test_sshd_match_in_an_included_file_ends_with_that_file() {
    CURRENT_TEST="test_sshd_match_in_an_included_file_ends_with_that_file"
    setup_test_root
    write_root_file "/etc/ssh/sshd_config" "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes"
    write_root_file "/etc/ssh/sshd_config.d/10-git.conf" "Match User git\n  PermitRootLogin no"
    assert_control "5.2.8" "FAIL" "PermitRootLogin = yes"
}

test_sshd_config_that_includes_itself_is_skipped() {
    CURRENT_TEST="test_sshd_config_that_includes_itself_is_skipped"
    setup_test_root
    write_root_file "/etc/ssh/sshd_config" \
        "Include /etc/ssh/sshd_config\nInclude /etc/ssh/sshd_config\nInclude /etc/ssh/sshd_config\nPermitRootLogin no"
    assert_control "5.2.8" "SKIP"
}

test_sshd_algorithm_list_prefixes() {
    setup_test_root
    _assert_sshd_cases "test_sshd_algorithm_list_prefixes" <<'CASES'
5.2.11|FAIL|Ciphers +3des-cbc
5.2.11|FAIL|Ciphers ^aes256-gcm@openssh.com,aes256-cbc
5.2.12|FAIL|MACs +hmac-md5
5.2.13|FAIL|KexAlgorithms +diffie-hellman-group1-sha1
5.2.11|WARN|Ciphers -chacha20-poly1305@openssh.com,aes256-cbc
5.2.12|WARN|MACs -hmac-sha1*,umac-64*
5.2.11|WARN|Ciphers ^aes256-gcm@openssh.com
5.2.11|PASS|Ciphers aes256-gcm@openssh.com,aes256-ctr
5.2.11|FAIL|Ciphers aes256-ctr,aes256-cbc
CASES
}

test_sshd_time_values_are_compared_in_seconds() {
    setup_test_root
    _assert_sshd_cases "test_sshd_time_values_are_compared_in_seconds" <<'CASES'
5.2.14|PASS|LoginGraceTime 1m
5.2.14|PASS|LoginGraceTime 30s
5.2.14|PASS|LoginGraceTime 0m45S
5.2.14|PASS|LoginGraceTime 060
5.2.14|FAIL|LoginGraceTime 0
5.2.14|FAIL|LoginGraceTime 0h
5.2.14|FAIL|LoginGraceTime 1m30s
5.2.14|FAIL|LoginGraceTime 074
5.2.14|FAIL|LoginGraceTime 1h
5.2.14|FAIL|LoginGraceTime soon
CASES
}

test_sshd_max_auth_tries_must_be_a_small_number() {
    setup_test_root
    _assert_sshd_cases "test_sshd_max_auth_tries_must_be_a_small_number" <<'CASES'
5.2.6|PASS|MaxAuthTries 3
5.2.6|FAIL|MaxAuthTries 5
5.2.6|FAIL|MaxAuthTries 08
5.2.6|FAIL|MaxAuthTries six
CASES
}

test_sshd_settings_come_from_sshd_on_a_live_system() {
    CURRENT_TEST="test_sshd_settings_come_from_sshd_on_a_live_system"
    setup_test_root
    SYSROOT="/"
    stub_output sshd -T "permitrootlogin without-password\nciphers aes256-ctr,3des-cbc"
    assert_equals "effective settings" $'permitrootlogin without-password\nciphers aes256-ctr,3des-cbc' \
        "$(_sshd_settings)"
}

test_cron_must_be_enabled_and_running() {
    CURRENT_TEST="test_cron_must_be_enabled_and_running"
    setup_test_root
    SYSROOT="/"
    stub_command systemctl "exit 0"
    assert_control "5.1.1" "PASS" "enabled and running"

    # shellcheck disable=SC2016 # $1 belongs to the generated stub
    stub_command systemctl '[ "$1" != is-active ]'
    assert_control "5.1.1" "FAIL" "not running"

    stub_command systemctl "exit 1"
    assert_control "5.1.1" "FAIL" "not enabled"
}

test_cron_needs_a_unit_link_in_a_test_root() {
    CURRENT_TEST="test_cron_needs_a_unit_link_in_a_test_root"
    setup_test_root
    assert_control "5.1.1" "PASS"

    rm "${TEST_ROOT}/etc/systemd/system/multi-user.target.wants/cron.service"
    assert_control "5.1.1" "FAIL" "not enabled"
}
