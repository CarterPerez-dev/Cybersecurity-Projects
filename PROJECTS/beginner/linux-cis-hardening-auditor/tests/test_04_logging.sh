#!/usr/bin/env bash
# ©AngelaMos | 2026
# test_04_logging.sh
#
# Tests for Section 4 (Logging and Auditing) checks
#
# Uses pass and fail fixture directories to verify auditd installation
# (4.1.1), boot-time audit parameter in GRUB (4.1.3), audit backlog
# limit (4.1.4), time change audit rules (4.1.5), rsyslog installation
# (4.2.1), rsyslog FileCreateMode (4.2.3), and logging rule presence
# (4.2.4). Each test asserts the expected status and evidence substring
# matches against fixture /etc/default/grub, /etc/audit/rules.d/, and
# /etc/rsyslog.conf contents. Edited copies of the passing fixture cover
# commented and lookalike audit rules, several spellings of a valid one,
# kernel parameters that only contain the wanted one, file modes that
# are small numbers but grant too much, and rsyslog rules that come
# before the file mode is set.
#
# Connects to:
#   checks/04_logging.sh  - check functions under test
#   tests/test_helpers.sh  - setup_test, setup_test_root,
#                             write_root_file, assert_status,
#                             assert_evidence_contains, assert_control,
#                             assert_both_fixtures

test_4_1_1_pass() {
    CURRENT_TEST="test_4_1_1_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_4_1_1
    assert_status "4.1.1" "PASS"
    assert_evidence_contains "4.1.1" "auditd"
}

test_4_1_1_fail() {
    CURRENT_TEST="test_4_1_1_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_4_1_1
    assert_status "4.1.1" "FAIL"
    assert_evidence_contains "4.1.1" "not installed"
}

test_4_1_3_pass() {
    CURRENT_TEST="test_4_1_3_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_4_1_3
    assert_status "4.1.3" "PASS"
    assert_evidence_contains "4.1.3" "audit=1"
}

test_4_1_3_fail() {
    CURRENT_TEST="test_4_1_3_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_4_1_3
    assert_status "4.1.3" "FAIL"
    assert_evidence_contains "4.1.3" "audit=1"
}

test_4_1_4_pass() {
    CURRENT_TEST="test_4_1_4_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_4_1_4
    assert_status "4.1.4" "PASS"
    assert_evidence_contains "4.1.4" "backlog"
}

test_4_1_4_fail() {
    CURRENT_TEST="test_4_1_4_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_4_1_4
    assert_status "4.1.4" "FAIL"
    assert_evidence_contains "4.1.4" "backlog"
}

test_4_1_5_pass() {
    CURRENT_TEST="test_4_1_5_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_4_1_5
    assert_status "4.1.5" "PASS"
    assert_evidence_contains "4.1.5" "Time change"
}

test_4_1_5_fail() {
    CURRENT_TEST="test_4_1_5_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_4_1_5
    assert_status "4.1.5" "FAIL"
    assert_evidence_contains "4.1.5" "Missing audit rules"
}

test_4_2_1_pass() {
    CURRENT_TEST="test_4_2_1_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_4_2_1
    assert_status "4.2.1" "PASS"
    assert_evidence_contains "4.2.1" "rsyslog"
}

test_4_2_1_fail() {
    CURRENT_TEST="test_4_2_1_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_4_2_1
    assert_status "4.2.1" "FAIL"
    assert_evidence_contains "4.2.1" "not installed"
}

test_4_2_3_pass() {
    CURRENT_TEST="test_4_2_3_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_4_2_3
    assert_status "4.2.3" "PASS"
    assert_evidence_contains "4.2.3" "0640"
}

test_4_2_3_fail() {
    CURRENT_TEST="test_4_2_3_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_4_2_3
    assert_status "4.2.3" "FAIL"
    assert_evidence_contains "4.2.3" "0777"
}

test_4_2_4_pass() {
    CURRENT_TEST="test_4_2_4_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_4_2_4
    assert_status "4.2.4" "PASS"
    assert_evidence_contains "4.2.4" "logging rule"
}

test_4_2_4_fail() {
    CURRENT_TEST="test_4_2_4_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_4_2_4
    assert_status "4.2.4" "FAIL"
    assert_evidence_contains "4.2.4" "No logging rules"
}

test_logging_controls_on_both_fixtures() {
    assert_both_fixtures "test_logging_controls_on_both_fixtures" <<'CASES'
4.1.2|auditd service is enabled|not enabled
4.1.6|User/group change|/etc/group /etc/passwd /etc/gshadow /etc/shadow /etc/security/opasswd
4.1.7|Network environment|sethostname setdomainname /etc/issue /etc/hosts /etc/networks
4.1.8|MAC policy change|/etc/apparmor/
4.1.9|Login/logout event|/var/log/lastlog /var/run/faillock/
4.1.10|Session initiation|/var/run/utmp /var/log/wtmp /var/log/btmp
4.1.11|DAC permission change|chmod chown fchmod fchown lchown setxattr
4.1.12|Unauthorized file access|EACCES EPERM
4.1.13|File system mount|mount
4.1.14|File deletion|unlink rename
4.2.2|rsyslog service is enabled|not enabled
CASES
}

test_commented_audit_rules_do_not_count() {
    CURRENT_TEST="test_commented_audit_rules_do_not_count"
    local id rules
    setup_test_root
    rules=$(< "${TEST_ROOT}/etc/audit/rules.d/cis.rules")
    write_root_file "/etc/audit/rules.d/cis.rules" "# ${rules//$'\n'/$'\n'# }"

    for id in 4.1.5 4.1.6 4.1.7 4.1.8 4.1.9 4.1.10 4.1.11 4.1.12 4.1.13 4.1.14; do
        assert_control "$id" "FAIL"
    done
}

test_audit_rules_match_whole_names() {
    local id expected rule
    setup_test_root

    while IFS='|' read -r id expected rule; do
        CURRENT_TEST="test_audit_rules_match_whole_names (${rule})"
        write_root_file "/etc/audit/rules.d/cis.rules" "$rule"
        assert_control "$id" "$expected"
    done <<'CASES'
4.1.8|PASS|-w /etc/apparmor -p wa -k MAC-policy
4.1.8|PASS|-a always,exit -F dir=/etc/apparmor/ -F perm=wa -k MAC-policy
4.1.8|PASS|-w /etc/selinux/ -p wa -k MAC-policy
4.1.8|FAIL|-w /etc/apparmor.d/ -p wa -k MAC-policy
4.1.11|PASS|-a always,exit -F arch=b64 -S chmod,chown,fchmod,fchown,lchown,setxattr -k perm_mod
4.1.11|FAIL|-a always,exit -F arch=b64 -S fchmod,fchown,lchown,fsetxattr -k perm_mod
4.1.12|PASS|-a always,exit -S open -F exit=-EACCES -k access\n-a always,exit -S open -F exit=-EPERM -k access
4.1.12|FAIL|-w /srv/share -p r -k EACCES-EPERM
4.1.13|PASS|-a exit,always -F arch=b64 -S mount -k mounts
4.1.13|PASS|  -a always,exit -F arch=b64 -S umount2 -S mount -k mounts
4.1.13|FAIL|-w /etc/fstab -p wa -k mount
4.1.13|FAIL|-a always,exit -F arch=b64 -S umount2 -k mount
4.1.13|FAIL|-a never,exit -F arch=b64 -S mount -k mounts
4.1.14|FAIL|-a always,exit -F arch=b64 -S unlinkat,renameat -k delete
CASES
}

test_audit_watch_on_a_similar_file_does_not_count() {
    CURRENT_TEST="test_audit_watch_on_a_similar_file_does_not_count"
    local rules
    setup_test_root
    rules=$(< "${TEST_ROOT}/etc/audit/rules.d/cis.rules")
    write_root_file "/etc/audit/rules.d/cis.rules" "${rules//\/etc\/passwd -p//etc/passwd- -p}"
    assert_control "4.1.6" "FAIL" "/etc/passwd"
}

test_audit_rules_are_read_from_the_compiled_file() {
    CURRENT_TEST="test_audit_rules_are_read_from_the_compiled_file"
    setup_test_root
    mv "${TEST_ROOT}/etc/audit/rules.d/cis.rules" "${TEST_ROOT}/etc/audit/audit.rules"
    assert_control "4.1.5" "PASS"
    assert_control "4.1.8" "PASS"
}

test_kernel_parameters_match_as_whole_words() {
    local id expected line
    setup_test_root

    while IFS='|' read -r id expected line; do
        CURRENT_TEST="test_kernel_parameters_match_as_whole_words (${line})"
        write_root_file "/etc/default/grub" "$line"
        assert_control "$id" "$expected"
    done <<'CASES'
4.1.3|PASS|GRUB_CMDLINE_LINUX="quiet audit=1"
4.1.3|PASS|GRUB_CMDLINE_LINUX=audit=1
4.1.3|PASS|GRUB_CMDLINE_LINUX='audit=1 quiet'
4.1.3|FAIL|GRUB_CMDLINE_LINUX="quiet noaudit=1"
4.1.3|FAIL|GRUB_CMDLINE_LINUX="audit=10"
4.1.3|FAIL|#GRUB_CMDLINE_LINUX="audit=1"
4.1.3|FAIL|GRUB_CMDLINE_LINUX="audit=1 audit=0"
4.1.3|PASS|GRUB_CMDLINE_LINUX="audit=0 audit=1"
4.1.3|FAIL|GRUB_CMDLINE_LINUX="audit=1"\nGRUB_CMDLINE_LINUX="quiet"
4.1.3|PASS|GRUB_CMDLINE_LINUX="audit=1"\nGRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX quiet"
4.1.3|PASS|GRUB_CMDLINE_LINUX=audit=1\nGRUB_CMDLINE_LINUX="quiet ${GRUB_CMDLINE_LINUX}"
4.1.3|FAIL|GRUB_CMDLINE_LINUX="audit=1"\nGRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX audit=0"
4.1.3|FAIL|GRUB_CMDLINE_LINUX="audit=1"\nGRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX_DEFAULT quiet"
4.1.4|PASS|GRUB_CMDLINE_LINUX="audit=1 audit_backlog_limit=16384"
4.1.4|PASS|GRUB_CMDLINE_LINUX="audit_backlog_limit=64 audit_backlog_limit=8192"
4.1.4|FAIL|GRUB_CMDLINE_LINUX="audit_backlog_limit=8191"
4.1.4|FAIL|GRUB_CMDLINE_LINUX="my_audit_backlog_limit=8192"
CASES
}

test_file_create_mode_is_compared_bit_by_bit() {
    local expected line
    setup_test_root

    while IFS='|' read -r expected line; do
        CURRENT_TEST="test_file_create_mode_is_compared_bit_by_bit (${line})"
        write_root_file "/etc/rsyslog.conf" "$line"
        assert_control "4.2.3" "$expected"
    done <<'CASES'
PASS|$FileCreateMode 0640
PASS|$FileCreateMode 0600
PASS|$filecreatemode 0400
FAIL|$FileCreateMode 0604
FAIL|$FileCreateMode 0466
FAIL|$FileCreateMode 0641
CASES
}

test_file_create_mode_applies_to_the_rules_below_it() {
    local expected config
    setup_test_root

    while IFS='|' read -r expected config; do
        CURRENT_TEST="test_file_create_mode_applies_to_the_rules_below_it (${config})"
        write_root_file "/etc/rsyslog.conf" "$config"
        assert_control "4.2.3" "$expected"
    done <<'CASES'
PASS|$FileCreateMode 0640\n*.* /var/log/syslog
PASS|$FileCreateMode 0640\n*.*;auth,authpriv.none\t\t-/var/log/syslog
PASS|$FileCreateMode 0640\n$IncludeConfig /etc/rsyslog.d/*.conf
PASS|$FileCreateMode 0640\nmail.* -/var/log/mail.log\n$FileCreateMode 0600\nauth.* /var/log/auth.log
PASS|#*.* /var/log/syslog\n$FileCreateMode 0640
PASS|*.emerg :omusrmsg:*\n$FileCreateMode 0640\n*.* /var/log/syslog
PASS|*.* @@loghost.example.com\n$FileCreateMode 0640\n*.* /var/log/syslog
PASS|$FileCreateMode 0644\n$FileCreateMode 0640\n*.* /var/log/syslog
FAIL|:msg, contains, "error" -/var/log/errors\n$FileCreateMode 0640
FAIL|if $msg contains "error" then /var/log/errors\n$FileCreateMode 0640
FAIL|*.* /var/log/syslog\n$FileCreateMode 0640
FAIL|auth,authpriv.*\t\t\t/var/log/auth.log\n$FileCreateMode 0640\n*.* /var/log/syslog
FAIL|$IncludeConfig /etc/rsyslog.d/*.conf\n$FileCreateMode 0640\n*.* /var/log/syslog
FAIL|include(file="/etc/rsyslog.d/*.conf")\n$FileCreateMode 0640
FAIL|$FileCreateMode 0644\nmail.* -/var/log/mail.log\n$FileCreateMode 0640\nauth.* /var/log/auth.log
FAIL|$FileCreateMode 0640\nauth.* /var/log/auth.log\n$FileCreateMode 0644\nmail.* -/var/log/mail.log
CASES

    CURRENT_TEST="test_file_create_mode_applies_to_the_rules_below_it (evidence)"
    write_root_file "/etc/rsyslog.conf" "*.* /var/log/syslog\n\$FileCreateMode 0640"
    assert_control "4.2.3" "FAIL" "set below the first logging rule"
    write_root_file "/etc/rsyslog.conf" "*.* /var/log/syslog"
    assert_control "4.2.3" "FAIL" "not set in rsyslog.conf"
}

test_logging_rules_are_recognized_in_every_form() {
    local expected config
    setup_test_root

    while IFS='|' read -r expected config; do
        CURRENT_TEST="test_logging_rules_are_recognized_in_every_form (${config})"
        write_root_file "/etc/rsyslog.conf" "$config"
        assert_control "4.2.4" "$expected"
    done <<'CASES'
PASS|*.*;auth,authpriv.none\t\t-/var/log/syslog
PASS|auth,authpriv.*\t\t\t/var/log/auth.log
PASS|cron.*\t\t\t\t-/var/log/cron.log
PASS|local7.info /var/log/boot.log
PASS|*.* @@loghost.example.com:6514
PASS|*.* @192.0.2.10
PASS|$IncludeConfig /etc/rsyslog.d/*.conf
FAIL|#*.* /var/log/syslog
FAIL|$WorkDirectory /var/spool/rsyslog
FAIL|*.emerg :omusrmsg:*
CASES
}

test_file_create_mode_must_be_one_rsyslog_accepts() {
    local mode
    setup_test_root

    for mode in 640 0888 06 rw-r-----; do
        CURRENT_TEST="test_file_create_mode_must_be_one_rsyslog_accepts (${mode})"
        write_root_file "/etc/rsyslog.conf" "\$FileCreateMode ${mode}"
        assert_control "4.2.3" "FAIL" "$mode"
    done
}
