#!/usr/bin/env bash
# ©AngelaMos | 2026
# test_06_maintenance.sh
#
# Tests for Section 6 (System Maintenance) checks
#
# Uses pass and fail fixture directories to verify duplicate UID
# detection (6.2.1), duplicate GID detection (6.2.2), duplicate
# username detection (6.2.3), UID 0 root-only enforcement (6.2.4),
# and legacy NIS '+' entry detection (6.2.5). Each test asserts
# the expected status and evidence substrings against fixture
# /etc/passwd and /etc/group contents. The file permission helper runs
# in live mode against real files owned by the current user. Every
# permission control, including the one for SSH host keys (5.2.3), is
# asserted to apply the limit of its own file and to skip in a test root.
#
# Connects to:
#   checks/06_maintenance.sh - check functions under test
#   checks/05_access.sh      - check_5_2_3
#   checks/00_shared.sh      - _check_file_permissions
#   tests/test_helpers.sh    - setup_test, setup_test_root,
#                               assert_status, assert_evidence_contains,
#                               assert_control

test_6_2_1_pass() {
    CURRENT_TEST="test_6_2_1_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_6_2_1
    assert_status "6.2.1" "PASS"
    assert_evidence_contains "6.2.1" "No duplicate UIDs"
}

test_6_2_1_fail() {
    CURRENT_TEST="test_6_2_1_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_6_2_1
    assert_status "6.2.1" "FAIL"
    assert_evidence_contains "6.2.1" "Duplicate UIDs"
}

test_6_2_4_pass() {
    CURRENT_TEST="test_6_2_4_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_6_2_4
    assert_status "6.2.4" "PASS"
    assert_evidence_contains "6.2.4" "Only root has UID 0"
}

test_6_2_4_fail() {
    CURRENT_TEST="test_6_2_4_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_6_2_4
    assert_status "6.2.4" "FAIL"
    assert_evidence_contains "6.2.4" "Non-root accounts with UID 0"
}

test_6_2_5_pass() {
    CURRENT_TEST="test_6_2_5_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_6_2_5
    assert_status "6.2.5" "PASS"
    assert_evidence_contains "6.2.5" "No legacy + entries"
}

test_6_2_5_fail() {
    CURRENT_TEST="test_6_2_5_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_6_2_5
    assert_status "6.2.5" "FAIL"
    assert_evidence_contains "6.2.5" "Legacy + entries"
}

test_6_2_2_pass() {
    CURRENT_TEST="test_6_2_2_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_6_2_2
    assert_status "6.2.2" "PASS"
    assert_evidence_contains "6.2.2" "No duplicate GIDs"
}

test_6_2_3_pass() {
    CURRENT_TEST="test_6_2_3_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_6_2_3
    assert_status "6.2.3" "PASS"
    assert_evidence_contains "6.2.3" "No duplicate user names"
}

test_duplicates_are_listed_on_one_line() {
    local id expected file content
    setup_test_root

    while IFS='|' read -r id expected file content; do
        CURRENT_TEST="test_duplicates_are_listed_on_one_line (${id})"
        write_root_file "$file" "$content"
        assert_control "$id" "FAIL" "$expected"
    done <<'CASES'
6.2.1|Duplicate UIDs found: 1000, 1001|/etc/passwd|a:x:1000:1::/:/bin/sh\nb:x:1000:2::/:/bin/sh\nc:x:1001:3::/:/bin/sh\nd:x:1001:4::/:/bin/sh
6.2.2|Duplicate GIDs found: 50, 60|/etc/group|a:x:50:\nb:x:50:\nc:x:60:\nd:x:60:
6.2.3|Duplicate user names found: a, b|/etc/passwd|a:x:1:1::/:/bin/sh\na:x:2:2::/:/bin/sh\nb:x:3:3::/:/bin/sh\nb:x:4:4::/:/bin/sh
6.2.4|Non-root accounts with UID 0: admin, toor|/etc/passwd|root:x:0:0::/:/bin/sh\nadmin:x:0:0::/:/bin/sh\ntoor:x:00:0::/:/bin/sh
CASES
}

test_blank_lines_and_nis_entries_are_no_duplicates() {
    CURRENT_TEST="test_blank_lines_and_nis_entries_are_no_duplicates"
    setup_test_root
    write_root_file "/etc/passwd" "\nroot:x:0:0:root:/root:/bin/bash\n\n+@admins::::::\n+@staff::::::"
    write_root_file "/etc/group" "root:x:0:\n\n\n+:::\n+:::"
    assert_control "6.2.1" "PASS"
    assert_control "6.2.2" "PASS"
    assert_control "6.2.3" "PASS"
    assert_control "6.2.4" "PASS" "Only root has UID 0"
}

test_a_system_without_any_uid_0_account_is_a_warning() {
    CURRENT_TEST="test_a_system_without_any_uid_0_account_is_a_warning"
    setup_test_root
    write_root_file "/etc/passwd" "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin"
    assert_control "6.2.4" "WARN" "No accounts with UID 0 found"
}

test_legacy_entries_are_found_in_every_account_file() {
    local file
    for file in /etc/passwd /etc/shadow /etc/group; do
        CURRENT_TEST="test_legacy_entries_are_found_in_every_account_file (${file})"
        setup_test_root
        echo "+::::::" >> "${TEST_ROOT}${file}"
        assert_control "6.2.5" "FAIL" "$file"
    done
}

test_permission_controls_apply_their_own_limit() {
    local id path widest wider group
    setup_test_root
    mkdir -p "${TEST_ROOT}/etc/cron.hourly" "${TEST_ROOT}/etc/cron.daily"

    # Only the mode is real: a normal user cannot create files owned by root.
    # shellcheck disable=SC2317,SC2329 # called by the check under test
    run_cmd() { echo "$(stat -Lc %a "${!#}") root ${group}"; }
    while read -r id path widest wider group; do
        CURRENT_TEST="test_permission_controls_apply_their_own_limit (${path})"
        [[ -e "${TEST_ROOT}${path}" ]] || write_root_file "$path" ""
        chmod "$widest" "${TEST_ROOT}${path}"
        assert_control "$id" "PASS" "${path} permissions ${widest}, owned by root:${group}"
        chmod "$wider" "${TEST_ROOT}${path}"
        assert_control "$id" "FAIL" "permissions ${wider} (expected ${widest} or stricter)"
        group="users"
        assert_control "$id" "FAIL" "group is users"
    done <<'CASES'
1.4.2 /boot/grub/grub.cfg 600 640 root
5.1.2 /etc/crontab 600 604 root
5.1.3 /etc/cron.hourly 700 750 root
5.1.4 /etc/cron.daily 700 705 root
5.2.1 /etc/ssh/sshd_config 600 644 root
6.1.1 /etc/passwd 644 664 root
6.1.2 /etc/shadow 640 644 shadow
6.1.3 /etc/group 644 646 root
6.1.4 /etc/gshadow 640 660 shadow
6.1.5 /etc/passwd- 644 664 root
CASES
    source "${PROJECT_DIR}/src/lib/utils.sh"
}

test_ssh_host_keys_have_to_be_private() {
    local key_owner="root"
    local ssh_dir
    setup_test_root
    ssh_dir="${TEST_ROOT}/etc/ssh"

    CURRENT_TEST="test_ssh_host_keys_have_to_be_private (no keys)"
    assert_control "5.2.3" "SKIP" "No SSH host private keys found"

    # shellcheck disable=SC2317,SC2329 # called by the check under test
    run_cmd() { echo "$(stat -Lc %a "${!#}") ${key_owner}"; }
    write_root_file "/etc/ssh/ssh_host_rsa_key" "not a real key"
    write_root_file "/etc/ssh/ssh_host_ed25519_key" "not a real key"
    write_root_file "/etc/ssh/ssh_host_ed25519_key.pub" "not a real key"
    chmod 644 "${ssh_dir}/ssh_host_ed25519_key.pub"

    CURRENT_TEST="test_ssh_host_keys_have_to_be_private (600 and 400)"
    chmod 600 "${ssh_dir}/ssh_host_rsa_key"
    chmod 400 "${ssh_dir}/ssh_host_ed25519_key"
    assert_control "5.2.3" "PASS" "All 2 SSH private key file(s) have correct permissions"

    CURRENT_TEST="test_ssh_host_keys_have_to_be_private (one readable by its group)"
    chmod 640 "${ssh_dir}/ssh_host_ed25519_key"
    assert_control "5.2.3" "FAIL" "Insecure SSH private key files: ssh_host_ed25519_key(640/root)"

    CURRENT_TEST="test_ssh_host_keys_have_to_be_private (wrong owner)"
    chmod 600 "${ssh_dir}/ssh_host_ed25519_key"
    key_owner="backup"
    assert_control "5.2.3" "FAIL" "ssh_host_ed25519_key(600/backup), ssh_host_rsa_key(600/backup)"

    source "${PROJECT_DIR}/src/lib/utils.sh"
}

_check_own_file() {
    local id="$1" path="$2" limit="$3"
    _check_file_permissions "$id" "$path" "$limit" \
        "$(stat -c %U "$TEST_ROOT")" "$(stat -c %G "$TEST_ROOT")"
}

test_file_modes_are_compared_bit_by_bit() {
    local mode limit expected path
    setup_test_root
    SYSROOT="/"
    path="${TEST_ROOT}/etc/shadow"

    while read -r mode limit expected; do
        CURRENT_TEST="test_file_modes_are_compared_bit_by_bit (${mode} against ${limit})"
        chmod "$mode" "$path"
        _check_own_file "6.1.2" "$path" "$limit"
        assert_status "6.1.2" "$expected"
    done <<'CASES'
0640 640 PASS
0600 640 PASS
0000 640 PASS
0644 640 FAIL
0604 640 FAIL
0606 640 FAIL
0622 644 FAIL
0444 600 FAIL
0400 600 PASS
4600 600 FAIL
CASES
}

test_directory_modes_are_compared_bit_by_bit() {
    local mode expected path
    setup_test_root
    SYSROOT="/"
    path="${TEST_ROOT}/etc/cron.daily"
    mkdir "$path"

    while read -r mode expected; do
        CURRENT_TEST="test_directory_modes_are_compared_bit_by_bit (${mode})"
        chmod "$mode" "$path"
        _check_own_file "5.1.4" "$path" "700"
        assert_status "5.1.4" "$expected"
    done <<'CASES'
0700 PASS
0500 PASS
0755 FAIL
0577 FAIL
0677 FAIL
CASES
}

test_permissions_follow_symbolic_links() {
    CURRENT_TEST="test_permissions_follow_symbolic_links"
    setup_test_root
    SYSROOT="/"
    chmod 600 "${TEST_ROOT}/etc/ssh/sshd_config"
    ln -s sshd_config "${TEST_ROOT}/etc/ssh/linked"
    _check_own_file "5.2.1" "${TEST_ROOT}/etc/ssh/linked" "600"
    assert_status "5.2.1" "PASS"
}

test_wrong_owner_and_group_fail() {
    CURRENT_TEST="test_wrong_owner_and_group_fail"
    setup_test_root
    SYSROOT="/"
    chmod 600 "${TEST_ROOT}/etc/shadow"
    _check_file_permissions "6.1.2" "${TEST_ROOT}/etc/shadow" "640" "no-such-user" "no-such-group"
    assert_status "6.1.2" "FAIL"
    assert_evidence_contains "6.1.2" "expected no-such-user"
    assert_evidence_contains "6.1.2" "expected no-such-group"
}

test_permission_controls_are_skipped_in_a_test_root() {
    CURRENT_TEST="test_permission_controls_are_skipped_in_a_test_root"
    local id
    setup_test_root
    mkdir -p "${TEST_ROOT}/etc/cron.hourly" "${TEST_ROOT}/etc/cron.daily"
    write_root_file "/boot/grub/grub.cfg" "set timeout=5"
    write_root_file "/etc/passwd-" "root:x:0:0:root:/root:/bin/bash"
    write_root_file "/etc/ssh/ssh_host_ed25519_key" "not a real key"
    chmod -R 777 "$TEST_ROOT"

    for id in 1.4.2 5.1.2 5.1.3 5.1.4 5.2.1 5.2.3 6.1.1 6.1.2 6.1.3 6.1.4 6.1.5; do
        assert_control "$id" "SKIP" "live system"
    done
}
