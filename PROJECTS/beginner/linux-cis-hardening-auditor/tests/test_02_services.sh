#!/usr/bin/env bash
# ©AngelaMos | 2026
# test_02_services.sh
#
# Tests for Section 2 (Services) checks
#
# Uses pass and fail fixture directories to verify xinetd removal
# (2.1.1), X Window System absence (2.2.1), HTTP server detection
# for apache2 (2.2.9), and MTA local-only configuration via Postfix
# inet_interfaces (2.2.15). Each test asserts the expected status
# and evidence substrings against both compliant and non-compliant
# fixture filesystems. Every service control is also run against each
# file that gives the service away, against files that other packages
# install without it, and against the answers of dpkg-query. Further
# tests of 2.2.15 cover Exim's dc_local_interfaces and listeners on
# port 25 as reported by a stand-in for ss.
#
# Connects to:
#   checks/02_services.sh - check functions under test
#   lib/utils.sh          - external_listeners
#   tests/test_helpers.sh  - setup_test, setup_test_root, stub_command,
#                             stub_output, write_root_file,
#                             assert_status, assert_evidence_contains,
#                             assert_control, assert_equals

test_2_1_1_pass() {
    CURRENT_TEST="test_2_1_1_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_2_1_1
    assert_status "2.1.1" "PASS"
    assert_evidence_contains "2.1.1" "not installed"
}

test_2_1_1_fail() {
    CURRENT_TEST="test_2_1_1_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_2_1_1
    assert_status "2.1.1" "FAIL"
    assert_evidence_contains "2.1.1" "xinetd"
}

test_2_2_1_pass() {
    CURRENT_TEST="test_2_2_1_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_2_2_1
    assert_status "2.2.1" "PASS"
    assert_evidence_contains "2.2.1" "not installed"
}

test_2_2_1_fail() {
    CURRENT_TEST="test_2_2_1_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_2_2_1
    assert_status "2.2.1" "FAIL"
    assert_evidence_contains "2.2.1" "X Window System"
}

test_2_2_9_pass() {
    CURRENT_TEST="test_2_2_9_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_2_2_9
    assert_status "2.2.9" "PASS"
    assert_evidence_contains "2.2.9" "No HTTP server"
}

test_2_2_9_fail() {
    CURRENT_TEST="test_2_2_9_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_2_2_9
    assert_status "2.2.9" "FAIL"
    assert_evidence_contains "2.2.9" "apache2"
}

test_2_2_15_pass() {
    CURRENT_TEST="test_2_2_15_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_2_2_15
    assert_status "2.2.15" "PASS"
    assert_evidence_contains "2.2.15" "loopback-only"
}

test_2_2_15_fail() {
    CURRENT_TEST="test_2_2_15_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_2_2_15
    assert_status "2.2.15" "FAIL"
    assert_evidence_contains "2.2.15" "inet_interfaces"
}

test_services_are_found_by_program_or_configuration() {
    local id path

    while IFS='|' read -r id path; do
        CURRENT_TEST="test_services_are_found_by_program_or_configuration (${path})"
        setup_test_root
        assert_control "$id" "PASS"
        write_root_file "$path" ""
        assert_control "$id" "FAIL"
    done <<'CASES'
2.1.1|/usr/sbin/xinetd
2.1.1|/etc/xinetd.conf
2.1.2|/etc/inetd.conf
2.2.1|/usr/bin/X
2.2.1|/usr/bin/Xorg
2.2.2|/usr/sbin/avahi-daemon
2.2.2|/etc/avahi/avahi-daemon.conf
2.2.3|/usr/sbin/cupsd
2.2.3|/etc/cups/cupsd.conf
2.2.4|/usr/sbin/dhcpd
2.2.4|/etc/dhcp/dhcpd.conf
2.2.5|/usr/sbin/slapd
2.2.5|/etc/ldap/slapd.d/cn=config.ldif
2.2.6|/usr/sbin/rpc.nfsd
2.2.6|/etc/exports
2.2.7|/usr/sbin/named
2.2.7|/etc/bind/named.conf
2.2.8|/usr/sbin/vsftpd
2.2.8|/etc/vsftpd.conf
2.2.9|/usr/sbin/apache2
2.2.9|/usr/sbin/nginx
2.2.9|/etc/nginx/nginx.conf
2.2.10|/usr/sbin/dovecot
2.2.10|/etc/dovecot/dovecot.conf
2.2.11|/usr/sbin/smbd
2.2.12|/usr/sbin/squid
2.2.12|/etc/squid/squid.conf
2.2.13|/usr/sbin/snmpd
2.2.13|/etc/snmp/snmpd.conf
2.2.14|/usr/sbin/ypserv
2.2.14|/etc/yp.conf
2.2.16|/etc/systemd/system/multi-user.target.wants/rsync.service
CASES

    CURRENT_TEST="test_services_are_found_by_program_or_configuration (rsync daemon)"
    setup_test_root
    write_root_file "/usr/bin/rsync" ""
    write_root_file "/etc/rsyncd.conf" "[backup]\npath = /srv"
    assert_control "2.2.16" "FAIL" "daemon configuration"
}

test_files_that_come_without_the_service_do_not_count() {
    local id path

    while IFS='|' read -r id path; do
        CURRENT_TEST="test_files_that_come_without_the_service_do_not_count (${path})"
        setup_test_root
        write_root_file "$path" ""
        assert_control "$id" "PASS"
    done <<'CASES'
2.1.1|/etc/xinetd.d/amanda
2.2.5|/etc/ldap/ldap.conf
2.2.11|/etc/samba/smb.conf
2.2.16|/usr/bin/rsync
CASES
}

test_services_are_found_by_package_on_a_live_system() {
    local id package
    setup_test_root
    SYSROOT="/"

    while read -r id package; do
        CURRENT_TEST="test_services_are_found_by_package_on_a_live_system (${package})"
        stub_output dpkg-query "-W -f=\${Status} ${package}" "install ok installed"
        assert_control "$id" "FAIL" "${package} is installed"
    done <<'CASES'
2.1.1 xinetd
2.1.2 openbsd-inetd
2.2.1 xserver-xorg
2.2.2 avahi-daemon
2.2.3 cups
2.2.4 isc-dhcp-server
2.2.5 slapd
2.2.6 nfs-kernel-server
2.2.7 bind9
2.2.8 vsftpd
2.2.9 apache2
2.2.9 nginx
2.2.10 dovecot-imapd
2.2.10 dovecot-pop3d
2.2.11 samba
2.2.12 squid
2.2.13 snmpd
2.2.14 nis
2.2.16 rsync
CASES
}

test_mta_verdict_needs_a_way_to_check() {
    CURRENT_TEST="test_mta_verdict_needs_a_way_to_check"
    setup_test_root
    rm -r "${TEST_ROOT}/etc/postfix"
    assert_control "2.2.15" "PASS" "No MTA found"
    write_root_file "/usr/sbin/sendmail" ""
    assert_control "2.2.15" "WARN" "its configuration is not checked"

    # The machine that runs the tests may have a mail server of its own.
    # shellcheck disable=SC2317,SC2329 # called by the check under test
    read_file() { return 1; }
    # shellcheck disable=SC2317,SC2329 # called by the check under test
    file_exists() { return 1; }
    SYSROOT="/"
    stub_command ss "exit 127"
    assert_control "2.2.15" "SKIP" "listening sockets"
    stub_output ss -tulnH "tcp   LISTEN 0      100    127.0.0.1:25   0.0.0.0:*"
    assert_control "2.2.15" "PASS" "not reachable from other hosts"
    source "${PROJECT_DIR}/src/lib/utils.sh"
}

test_exim_passes_only_on_loopback_addresses() {
    local expected setting
    setup_test_root
    rm -r "${TEST_ROOT}/etc/postfix"

    while IFS='|' read -r expected setting; do
        CURRENT_TEST="test_exim_passes_only_on_loopback_addresses (${setting})"
        write_root_file "/etc/exim4/update-exim4.conf.conf" "dc_eximconfig_configtype='local'\n${setting}"
        assert_control "2.2.15" "$expected" "Exim"
    done <<'CASES'
PASS|dc_local_interfaces='127.0.0.1 ; ::1'
PASS|dc_local_interfaces='127.0.0.1'
PASS|dc_local_interfaces="::1"
FAIL|dc_local_interfaces='0.0.0.0'
FAIL|dc_local_interfaces='127.0.0.1 ; 192.0.2.10'
FAIL|dc_local_interfaces=''
FAIL|dc_local_interfaces=' ; '
FAIL|dc_relay_domains=''
CASES
}

test_postfix_accepts_every_spelling_of_loopback() {
    local expected value
    setup_test_root

    while IFS='|' read -r expected value; do
        CURRENT_TEST="test_postfix_accepts_every_spelling_of_loopback (${value})"
        write_root_file "/etc/postfix/main.cf" "inet_interfaces = ${value}"
        assert_control "2.2.15" "$expected" "Postfix"
    done <<'CASES'
PASS|loopback-only
PASS|127.0.0.1, [::1]
PASS|localhost
FAIL|$myhostname, localhost
FAIL|all
CASES
}

test_mta_listening_on_any_address_fails() {
    local address
    setup_test_root
    SYSROOT="/"

    for address in "0.0.0.0" "[::]" "*" "192.0.2.10"; do
        CURRENT_TEST="test_mta_listening_on_any_address_fails (${address})"
        stub_output ss -tulnH "tcp   LISTEN 0      100    127.0.0.1:25   0.0.0.0:*\ntcp   LISTEN 0      100    ${address}:25   *:*"
        assert_control "2.2.15" "FAIL" "non-loopback interface on port 25"
    done
}

test_mta_listener_is_found_when_ss_keeps_writing() {
    CURRENT_TEST="test_mta_listener_is_found_when_ss_keeps_writing"
    setup_test_root
    SYSROOT="/"
    stub_command ss "echo 'tcp   LISTEN 0      100      0.0.0.0:25   0.0.0.0:*'
sleep 0.2
echo 'tcp   LISTEN 0      4096   127.0.0.1:631   0.0.0.0:*'"
    assert_control "2.2.15" "FAIL" "non-loopback interface on port 25"
}

test_external_listeners_leave_out_loopback() {
    CURRENT_TEST="test_external_listeners_leave_out_loopback"
    setup_test_root
    SYSROOT="/"
    stub_output ss -tulnH "$(printf '%s\n' \
        'udp   UNCONN 0      0      127.0.0.53%lo:53      0.0.0.0:*' \
        'udp   UNCONN 0      0           0.0.0.0:161     0.0.0.0:*' \
        'tcp   LISTEN 0      4096          [::1]:631        [::]:*' \
        'tcp   LISTEN 0      4096  [::ffff:127.0.0.1]:8005     *:*' \
        'tcp   LISTEN 0      128            [::]:22         [::]:*' \
        'tcp   LISTEN 0      128         0.0.0.0:22      0.0.0.0:*' \
        'udp   UNCONN 0      0      [fe80::1]%eth0:546      [::]:*')"
    assert_equals "listeners" $'tcp 22\nudp 161\nudp 546' "$(external_listeners)"
}
