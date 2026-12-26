#!/usr/bin/env bash
# ©AngelaMos | 2026
# test_unreadable.sh
#
# Tests for auditing files that the current user may not read
#
# Without root, /etc/shadow, the audit rules, and often sshd_config
# cannot be opened. A check must not take a file it could not read for an
# empty one, or a file in a directory it could not enter for a missing
# one: every control below has to be skipped, and the evidence has to
# name what was in the way. A verdict that the readable files already
# prove is still reported, and so is one that does not come from a file.
# Nothing here can fail for root, who may read everything, so the tests
# do nothing then.
#
# Connects to:
#   lib/utils.sh          - unreadable_path
#   checks/*.sh           - every check that reads or looks for a file
#   tests/test_helpers.sh - setup_test_root, write_root_file,
#                            stub_command, assert_control,
#                            assert_evidence_contains, assert_equals

_lock() {
    [[ -e "${TEST_ROOT}${1}" ]] || write_root_file "$1" ""
    chmod 000 "${TEST_ROOT}${2:-$1}"
}

_unlock() {
    chmod 755 "${TEST_ROOT}${1}"
}

test_controls_are_skipped_when_a_file_is_unreadable() {
    local id file locked
    (( EUID != 0 )) || return 0

    while IFS='|' read -r id file locked; do
        locked="${locked:-$file}"
        CURRENT_TEST="test_controls_are_skipped_when_a_file_is_unreadable (${id}, ${locked})"
        setup_test_root
        _lock "$file" "$locked"
        reset_results
        "check_${id//./_}" 2> "${TEST_ROOT}/stderr"
        assert_status "$id" "SKIP"
        assert_evidence_contains "$id" "(run as root)"
        assert_equals "error messages" "" "$(< "${TEST_ROOT}/stderr")"
        _unlock "$locked"
    done <<'CASES'
1.1.1|/etc/modprobe.d/cramfs.conf
1.1.1|/etc/modprobe.d/cramfs.conf|/etc/modprobe.d
1.2.1|/etc/fstab
1.2.2|/etc/fstab
1.2.3|/proc/mounts
1.3.1|/etc/apt/sources.list
1.3.1|/etc/apt/sources.list.d/debian.sources|/etc/apt/sources.list.d
1.3.2|/etc/apt/keyrings/debian.gpg|/etc/apt/keyrings
1.3.2|/etc/apt/trusted.gpg.d/debian.asc|/etc/apt/trusted.gpg.d
1.4.1|/boot/grub/grub.cfg
1.4.1|/boot/grub/grub.cfg|/boot/grub
1.4.1|/etc/grub.d/40_custom
1.4.2|/boot/grub/grub.cfg|/boot/grub
1.4.3|/etc/systemd/system/rescue.service.d/override.conf
1.5.3|/usr/sbin/prelink|/usr/sbin
2.1.1|/usr/sbin/xinetd|/usr/sbin
2.1.1|/etc/xinetd.conf|/etc
2.1.2|/etc/inetd.conf|/etc
2.2.1|/usr/bin/X|/usr/bin
2.2.2|/usr/sbin/avahi-daemon|/usr/sbin
2.2.2|/etc/avahi/avahi-daemon.conf|/etc/avahi
2.2.3|/usr/sbin/cupsd|/usr/sbin
2.2.3|/etc/cups/cupsd.conf|/etc/cups
2.2.4|/usr/sbin/dhcpd|/usr/sbin
2.2.4|/etc/dhcp/dhcpd.conf|/etc/dhcp
2.2.5|/usr/sbin/slapd|/usr/sbin
2.2.5|/etc/ldap/slapd.d/cn=config.ldif|/etc/ldap
2.2.6|/usr/sbin/rpc.nfsd|/usr/sbin
2.2.6|/etc/exports|/etc
2.2.7|/usr/sbin/named|/usr/sbin
2.2.7|/etc/bind/named.conf|/etc/bind
2.2.8|/usr/sbin/vsftpd|/usr/sbin
2.2.8|/etc/vsftpd.conf|/etc
2.2.9|/usr/sbin/apache2|/usr/sbin
2.2.9|/etc/apache2/apache2.conf|/etc/apache2
2.2.9|/etc/nginx/nginx.conf|/etc/nginx
2.2.10|/usr/sbin/dovecot|/usr/sbin
2.2.10|/etc/dovecot/dovecot.conf|/etc/dovecot
2.2.11|/usr/sbin/smbd|/usr/sbin
2.2.12|/usr/sbin/squid|/usr/sbin
2.2.12|/etc/squid/squid.conf|/etc/squid
2.2.13|/usr/sbin/snmpd|/usr/sbin
2.2.13|/etc/snmp/snmpd.conf|/etc/snmp
2.2.14|/usr/sbin/ypserv|/usr/sbin
2.2.14|/etc/yp.conf|/etc
2.2.15|/etc/postfix/main.cf
2.2.16|/usr/bin/rsync|/usr/bin
2.2.16|/etc/rsyncd.conf|/etc
2.2.16|/etc/systemd/system/multi-user.target.wants/rsync.service|/etc/systemd/system/multi-user.target.wants
3.3.1|/usr/sbin/iptables|/usr/sbin
3.3.2|/etc/iptables/rules.v4
3.4.2|/etc/modprobe.d/dccp.conf
4.1.1|/usr/sbin/auditd|/usr/sbin
4.1.2|/etc/systemd/system/multi-user.target.wants/auditd.service|/etc/systemd/system/multi-user.target.wants
4.1.3|/etc/default/grub
4.1.4|/etc/default/grub
4.1.5|/etc/audit/rules.d/cis.rules
4.1.8|/etc/audit/rules.d/cis.rules|/etc/audit/rules.d
4.1.14|/etc/audit/rules.d/cis.rules|/etc/audit
4.2.1|/usr/sbin/rsyslogd|/usr/sbin
4.2.2|/etc/systemd/system/multi-user.target.wants/rsyslog.service|/etc/systemd/system/multi-user.target.wants
4.2.3|/etc/rsyslog.conf
4.2.4|/etc/rsyslog.conf
5.1.1|/etc/systemd/system/multi-user.target.wants/cron.service|/etc/systemd/system/multi-user.target.wants
5.1.2|/etc/crontab|/etc
5.2.2|/etc/ssh/sshd_config
5.2.3|/etc/ssh/ssh_host_ed25519_key|/etc/ssh
5.2.4|/etc/ssh/sshd_config|/etc/ssh
5.2.8|/etc/ssh/sshd_config
5.2.11|/etc/ssh/sshd_config
5.2.14|/etc/ssh/sshd_config
5.3.1|/etc/pam.d/common-password
5.4.1|/etc/login.defs
5.4.2|/etc/login.defs
5.4.3|/etc/login.defs
5.5.1|/etc/pam.d/common-auth|/etc/pam.d
6.1.2|/etc/shadow|/etc
6.2.1|/etc/passwd
6.2.2|/etc/group
6.2.3|/etc/passwd
6.2.4|/etc/passwd
6.2.5|/etc/shadow
CASES
}

test_unreadable_limits_are_skipped() {
    (( EUID != 0 )) || return 0
    CURRENT_TEST="test_unreadable_limits_are_skipped"
    setup_test_root
    write_root_file "/etc/security/limits.conf" ""
    _lock "/etc/security/limits.d/core.conf"
    assert_control "1.5.2" "SKIP" "/etc/security/limits.d/core.conf"
}

test_mail_server_check_needs_to_see_every_mail_server() {
    (( EUID != 0 )) || return 0
    CURRENT_TEST="test_mail_server_check_needs_to_see_every_mail_server"
    setup_test_root
    rm -r "${TEST_ROOT}/etc/postfix"
    _lock "/etc/exim4/update-exim4.conf.conf"
    assert_control "2.2.15" "SKIP" "/etc/exim4/update-exim4.conf.conf"

    rm -r "${TEST_ROOT}/etc/exim4"
    _lock "/usr/sbin/sendmail" "/usr/sbin"
    assert_control "2.2.15" "SKIP" "/usr/sbin"
    _unlock "/usr/sbin"
    assert_control "2.2.15" "WARN" "sendmail"
}

test_unit_links_are_not_needed_when_systemctl_answers() {
    (( EUID != 0 )) || return 0
    local id
    setup_test_root
    stub_command systemctl "exit 1"
    # shellcheck disable=SC2317,SC2329 # called by the check under test
    unreadable_path() { echo "$1"; }
    SYSROOT="/"

    for id in 4.1.2 4.2.2 5.1.1; do
        CURRENT_TEST="test_unit_links_are_not_needed_when_systemctl_answers (${id})"
        assert_control "$id" "FAIL" "not enabled"
    done
    source "${PROJECT_DIR}/src/lib/utils.sh"
}

test_an_unreadable_drop_in_directory_makes_sshd_settings_unknown() {
    (( EUID != 0 )) || return 0
    CURRENT_TEST="test_an_unreadable_drop_in_directory_makes_sshd_settings_unknown"
    setup_test_root
    write_root_file "/etc/ssh/sshd_config" "Include sshd_config.d/*.conf\nPermitRootLogin no"
    write_root_file "/etc/ssh/sshd_config.d/50-cloud.conf" "PermitRootLogin yes"
    _lock "/etc/ssh/sshd_config.d/50-cloud.conf" "/etc/ssh/sshd_config.d"
    assert_control "5.2.8" "SKIP" "(run as root)"
    _unlock "/etc/ssh/sshd_config.d"
    assert_control "5.2.8" "FAIL"
}

test_what_readable_files_prove_is_still_reported() {
    (( EUID != 0 )) || return 0
    CURRENT_TEST="test_what_readable_files_prove_is_still_reported"
    setup_test_root
    write_root_file "/etc/passwd" "root:x:0:0:root:/root:/bin/bash\n+::::::"
    _lock "/etc/shadow"
    assert_control "6.2.5" "FAIL" "/etc/passwd"

    write_root_file "/proc/modules" "vfat 24576 1 - Live 0x0000000000000000"
    _lock "/etc/modprobe.d/local.conf"
    assert_control "1.1.8" "FAIL" "currently loaded"
    assert_control "1.1.1" "PASS" "cramfs.conf"

    _lock "/etc/audit/rules.d/local.rules"
    assert_control "4.1.5" "PASS"

    _lock "/etc/security/limits.d/core.conf"
    assert_control "1.5.2" "PASS"
}
