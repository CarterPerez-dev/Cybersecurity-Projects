#!/usr/bin/env bash
# ©AngelaMos | 2026
# test_03_network.sh
#
# Tests for Section 3 (Network Configuration) checks
#
# Uses pass and fail fixture directories to verify IP forwarding
# disabled (3.1.1), send_redirects disabled (3.1.2), martian packet
# logging enabled (3.2.1), TCP SYN cookies enabled (3.2.5), IPv6
# router advertisement rejection (3.2.6), and DCCP protocol module
# disabling (3.4.2). Each test asserts the expected status, most of
# them also key evidence substrings, from sysctl proc tree values and
# modprobe.d configs in the fixture filesystems. Edited copies of the
# passing fixture cover IPv6 and per-interface sysctl values, saved
# firewall rules with more than one table (3.3.2-3.3.4), a fake sysfs
# with wireless radios (3.4.1), and loaded protocol modules. Firewall
# coverage (3.3.5) runs against saved ss and iptables -S output.
#
# Connects to:
#   checks/03_network.sh - check functions under test
#   tests/test_helpers.sh - setup_test, setup_test_root, stub_output,
#                            write_root_file, assert_status,
#                            assert_evidence_contains, assert_control,
#                            assert_both_fixtures

test_3_1_1_pass() {
    CURRENT_TEST="test_3_1_1_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_3_1_1
    assert_status "3.1.1" "PASS"
    assert_evidence_contains "3.1.1" "IP forwarding is disabled"
}

test_3_1_1_fail() {
    CURRENT_TEST="test_3_1_1_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_3_1_1
    assert_status "3.1.1" "FAIL"
    assert_evidence_contains "3.1.1" "expected 0"
}

test_3_2_1_pass() {
    CURRENT_TEST="test_3_2_1_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_3_2_1
    assert_status "3.2.1" "PASS"
    assert_evidence_contains "3.2.1" "Suspicious packets are logged"
}

test_3_2_1_fail() {
    CURRENT_TEST="test_3_2_1_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_3_2_1
    assert_status "3.2.1" "FAIL"
    assert_evidence_contains "3.2.1" "expected 1"
}

test_3_2_5_pass() {
    CURRENT_TEST="test_3_2_5_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_3_2_5
    assert_status "3.2.5" "PASS"
    assert_evidence_contains "3.2.5" "TCP SYN Cookies enabled"
}

test_3_2_5_fail() {
    CURRENT_TEST="test_3_2_5_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_3_2_5
    assert_status "3.2.5" "FAIL"
    assert_evidence_contains "3.2.5" "expected 1"
}

test_3_4_2_pass() {
    CURRENT_TEST="test_3_4_2_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_3_4_2
    assert_status "3.4.2" "PASS"
    assert_evidence_contains "3.4.2" "dccp"
}

test_3_4_2_fail() {
    CURRENT_TEST="test_3_4_2_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_3_4_2
    assert_status "3.4.2" "FAIL"
    assert_evidence_contains "3.4.2" "dccp"
}

test_3_1_2_pass() {
    CURRENT_TEST="test_3_1_2_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_3_1_2
    assert_status "3.1.2" "PASS"
    assert_evidence_contains "3.1.2" "redirect sending disabled"
}

test_3_1_2_fail() {
    CURRENT_TEST="test_3_1_2_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_3_1_2
    assert_status "3.1.2" "FAIL"
}

test_3_2_6_pass() {
    CURRENT_TEST="test_3_2_6_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_3_2_6
    assert_status "3.2.6" "PASS"
    assert_evidence_contains "3.2.6" "router advertisements not accepted"
}

test_3_2_6_fail() {
    CURRENT_TEST="test_3_2_6_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_3_2_6
    assert_status "3.2.6" "FAIL"
    assert_evidence_contains "3.2.6" "expected 0"
}

test_network_controls_on_both_fixtures() {
    assert_both_fixtures "test_network_controls_on_both_fixtures" <<'CASES'
3.1.3|not accepted|ipv4.all=1
3.1.4|not accepted|ipv4.default=1
3.2.2|icmp_echo_ignore_broadcasts = 1|icmp_echo_ignore_broadcasts = 0 (expected 1)
3.2.3|icmp_ignore_bogus_error_responses = 1|icmp_ignore_bogus_error_responses = 0 (expected 1)
3.2.4|rp_filter = 1|rp_filter = 0 (expected 1)
3.4.3|/etc/modprobe.d/sctp.conf|disabling sctp
3.4.4|/etc/modprobe.d/rds.conf|disabling rds
3.4.5|/etc/modprobe.d/tipc.conf|disabling tipc
CASES
}

test_iptables_counts_as_a_package_or_a_program() {
    CURRENT_TEST="test_iptables_counts_as_a_package_or_a_program"
    setup_test_root
    assert_control "3.3.1" "FAIL" "not installed"
    write_root_file "/usr/sbin/iptables" ""
    assert_control "3.3.1" "PASS" "/usr/sbin/iptables"

    SYSROOT="/"
    stub_command dpkg-query "echo 'install ok installed'"
    assert_control "3.3.1" "PASS" "package is installed"
}

_assert_chain_policies() {
    local dropped="$1"
    local chain id
    while read -r id chain; do
        CURRENT_TEST="${2} (${chain}, only ${dropped} is DROP)"
        if [[ "$chain" == "$dropped" ]]; then
            assert_control "$id" "PASS" "${chain} chain default policy is DROP"
        else
            assert_control "$id" "FAIL" "${chain} chain default policy is ACCEPT"
        fi
    done <<'CASES'
3.3.2 INPUT
3.3.3 FORWARD
3.3.4 OUTPUT
CASES
}

test_chain_policies_come_from_the_filter_table_of_saved_rules() {
    local dropped id rules
    local nat="*nat\n:PREROUTING ACCEPT [0:0]\n:INPUT ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT"
    setup_test_root

    for id in 3.3.2 3.3.3 3.3.4; do
        CURRENT_TEST="test_chain_policies_come_from_the_filter_table_of_saved_rules (${id}, no rules)"
        assert_control "$id" "SKIP"
    done

    for dropped in INPUT FORWARD OUTPUT; do
        rules="*filter\n:INPUT ACCEPT [9:612]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [7:940]\nCOMMIT"
        rules="${rules/:${dropped} ACCEPT/:${dropped} DROP}"
        write_root_file "/etc/iptables/rules.v4" "${nat}\n${rules}\n${nat/nat/mangle}"
        _assert_chain_policies "$dropped" \
            "test_chain_policies_come_from_the_filter_table_of_saved_rules"
    done
}

test_chain_policies_come_from_iptables_on_a_live_system() {
    local dropped policies
    setup_test_root
    SYSROOT="/"

    for dropped in INPUT FORWARD OUTPUT; do
        policies="-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT"
        stub_output iptables -S "${policies/${dropped} ACCEPT/${dropped} DROP}\n-A INPUT -i lo -j ACCEPT"
        _assert_chain_policies "$dropped" "test_chain_policies_come_from_iptables_on_a_live_system"
    done
}

test_ip_forwarding_includes_ipv6() {
    CURRENT_TEST="test_ip_forwarding_includes_ipv6"
    setup_test_root
    write_root_file "/proc/sys/net/ipv6/conf/all/forwarding" "1"
    assert_control "3.1.1" "FAIL" "net.ipv6.conf.all.forwarding = 1"

    rm -r "${TEST_ROOT}/proc/sys/net/ipv6"
    assert_control "3.1.1" "PASS"
}

test_interface_sysctls_are_checked_where_the_kernel_uses_them() {
    local id expected key value
    while IFS='|' read -r id expected key value; do
        CURRENT_TEST="test_interface_sysctls_are_checked_where_the_kernel_uses_them (${key}=${value})"
        setup_test_root
        write_root_file "/proc/sys/net/${key}" "$value"
        assert_control "$id" "$expected"
    done <<'CASES'
3.2.6|FAIL|ipv6/conf/eth0/accept_ra|1
3.2.6|FAIL|ipv6/conf/eth0/accept_ra|2
3.2.6|FAIL|ipv6/conf/default/accept_ra|1
3.2.6|PASS|ipv6/conf/lo/accept_ra|1
3.1.4|FAIL|ipv6/conf/eth0/accept_redirects|1
3.1.4|FAIL|ipv4/conf/eth0/accept_redirects|1
3.1.4|PASS|ipv4/conf/lo/accept_redirects|1
3.1.2|FAIL|ipv4/conf/eth0/send_redirects|1
3.1.3|FAIL|ipv6/conf/all/accept_source_route|1
3.1.3|FAIL|ipv6/conf/default/accept_source_route|1
3.1.3|PASS|ipv4/conf/eth0/accept_source_route|1
3.2.4|FAIL|ipv4/conf/eth0/rp_filter|2
3.2.4|PASS|ipv4/conf/eth0/rp_filter|0
3.2.4|PASS|ipv4/conf/lo/rp_filter|2
CASES
}

test_interface_sysctl_evidence_names_the_interface() {
    CURRENT_TEST="test_interface_sysctl_evidence_names_the_interface"
    setup_test_root
    write_root_file "/proc/sys/net/ipv6/conf/enp3s0/accept_ra" "1"
    assert_control "3.2.6" "FAIL" "enp3s0"

    write_root_file "/proc/sys/net/ipv4/conf/enp3s0/rp_filter" "2"
    assert_control "3.2.4" "FAIL" "enp3s0"
}

test_interface_sysctl_evidence_is_shortened_for_many_interfaces() {
    CURRENT_TEST="test_interface_sysctl_evidence_is_shortened_for_many_interfaces"
    local total=$((EVIDENCE_LIST_LIMIT + 30))
    local i
    setup_test_root
    for (( i = 100; i < 100 + total; i++ )); do
        write_root_file "/proc/sys/net/ipv6/conf/veth${i}/accept_ra" "1"
        write_root_file "/proc/sys/net/ipv4/conf/veth${i}/rp_filter" "2"
    done
    assert_control "3.2.6" "FAIL" "ipv6.veth100=1, ipv6.veth101=1"
    assert_evidence_contains "3.2.6" " and 30 more (expected 0)"
    assert_control "3.2.4" "FAIL" " and 30 more"
}

test_router_advertisements_are_skipped_without_ipv6() {
    CURRENT_TEST="test_router_advertisements_are_skipped_without_ipv6"
    setup_test_root
    rm -r "${TEST_ROOT}/proc/sys/net/ipv6"
    assert_control "3.2.6" "SKIP"
}

_assert_firewall_coverage() {
    local expected="$1" evidence="$2" sockets="$3" rules="$4"
    stub_output ss -tulnH "$sockets"
    stub_output iptables -S "-P INPUT DROP\n-P FORWARD DROP\n-P OUTPUT ACCEPT\n${rules}"
    assert_control "3.3.5" "$expected" "$evidence"
}

test_firewall_coverage_matches_protocol_and_port() {
    CURRENT_TEST="test_firewall_coverage_matches_protocol_and_port"
    local ssh="tcp   LISTEN 0      128    0.0.0.0:22    0.0.0.0:*"
    local ssh_rule="-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT"
    setup_test_root
    SYSROOT="/"
    _assert_firewall_coverage "PASS" "" "$ssh" "$ssh_rule"
    _assert_firewall_coverage "FAIL" "161/udp" \
        "${ssh}\nudp   UNCONN 0      0    0.0.0.0:161    0.0.0.0:*" "$ssh_rule"
    _assert_firewall_coverage "FAIL" "53/tcp" \
        "tcp   LISTEN 0      128    *:53    *:*" "-A INPUT -p udp -m udp --dport 53 -j ACCEPT"
    _assert_firewall_coverage "FAIL" "22/tcp" "$ssh" "-A FORWARD -p tcp -m tcp --dport 22 -j ACCEPT"
    _assert_firewall_coverage "FAIL" "22/tcp" "$ssh" "-A INPUT -p tcp -m tcp ! --dport 22 -j DROP"
    _assert_firewall_coverage "FAIL" "22/tcp" "$ssh" \
        "-A INPUT -p tcp -m comment --comment \"later: --dport 22 rule\" -j DROP"
}

test_firewall_coverage_ignores_loopback_listeners() {
    CURRENT_TEST="test_firewall_coverage_ignores_loopback_listeners"
    local loopback="tcp   LISTEN 0      244    127.0.0.1:5432    0.0.0.0:*"
    loopback+="\nudp   UNCONN 0      0    127.0.0.53%lo:53    0.0.0.0:*"
    loopback+="\ntcp   LISTEN 0      4096    [::1]:631    [::]:*"
    setup_test_root
    SYSROOT="/"
    _assert_firewall_coverage "PASS" "" "$loopback" ""
    _assert_firewall_coverage "PASS" "" \
        "${loopback}\ntcp   LISTEN 0      128    0.0.0.0:22    0.0.0.0:*" \
        "-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT"
}

test_firewall_coverage_reads_port_lists_ranges_and_chains() {
    CURRENT_TEST="test_firewall_coverage_reads_port_lists_ranges_and_chains"
    local web="tcp   LISTEN 0      511    0.0.0.0:80    0.0.0.0:*\ntcp   LISTEN 0      511    [::]:443    [::]:*"
    setup_test_root
    SYSROOT="/"
    _assert_firewall_coverage "PASS" "" "$web" \
        "-A INPUT -p tcp -m multiport --dports 22,80,443 -j ACCEPT"
    _assert_firewall_coverage "PASS" "" "$web" \
        "-A INPUT -p tcp -m multiport --dports 22,80:100,400:443 -j ACCEPT"
    _assert_firewall_coverage "PASS" "" "tcp   LISTEN 0      128    0.0.0.0:8080    0.0.0.0:*" \
        "-A INPUT -p tcp -m tcp --dport 8000:8100 -j ACCEPT"
    _assert_firewall_coverage "FAIL" "8101/tcp" "tcp   LISTEN 0      128    0.0.0.0:8101    0.0.0.0:*" \
        "-A INPUT -p tcp -m tcp --dport 8000:8100 -j ACCEPT"
    _assert_firewall_coverage "PASS" "" "$web" \
        "-N ufw-before-input\n-N ufw-user-input\n-A INPUT -j ufw-before-input\n-A ufw-before-input -j ufw-user-input\n-A ufw-user-input -p tcp -m multiport --dports 80,443 -j ACCEPT"
    _assert_firewall_coverage "FAIL" "80/tcp, 443/tcp" "$web" \
        "-N unused\n-A unused -p tcp -m multiport --dports 80,443 -j ACCEPT"
}

test_firewall_coverage_reads_long_rule_sets() {
    CURRENT_TEST="test_firewall_coverage_reads_long_rule_sets"
    local rules="-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT"
    local i
    for (( i = 0; i < 5000; i++ )); do
        rules+="\n-A INPUT -s 10.$((i / 250)).$((i % 250)).0/24 -j DROP"
    done
    setup_test_root
    SYSROOT="/"
    _assert_firewall_coverage "PASS" "" "tcp   LISTEN 0      128    0.0.0.0:22    0.0.0.0:*" "$rules"
}

test_firewall_coverage_is_skipped_when_a_tool_fails() {
    CURRENT_TEST="test_firewall_coverage_is_skipped_when_a_tool_fails"
    setup_test_root
    SYSROOT="/"
    stub_command ss "exit 127"
    assert_control "3.3.5" "SKIP" "listening sockets"

    stub_output ss -tulnH "tcp   LISTEN 0      128    0.0.0.0:22    0.0.0.0:*"
    stub_command iptables "exit 4"
    assert_control "3.3.5" "SKIP" "iptables"
}

_write_radio() {
    local interface="$1" phy="$2" soft="$3" hard="$4"
    write_root_file "/sys/class/ieee80211/${phy}/rfkill0/soft" "$soft"
    write_root_file "/sys/class/ieee80211/${phy}/rfkill0/hard" "$hard"
    mkdir -p "${TEST_ROOT}/sys/class/net/${interface}"
    ln -s "../../ieee80211/${phy}" "${TEST_ROOT}/sys/class/net/${interface}/phy80211"
}

test_wireless_interfaces_are_found_by_driver_not_name() {
    local interface
    for interface in wlan0 wlp3s0 wlo1 wlx001122334455 uplink; do
        CURRENT_TEST="test_wireless_interfaces_are_found_by_driver_not_name (${interface})"
        setup_test_root
        mkdir -p "${TEST_ROOT}/sys/class/net/eth0"
        assert_control "3.4.1" "PASS" "No wireless interfaces"
        _write_radio "$interface" phy0 0 0
        assert_control "3.4.1" "FAIL" "$interface"
    done
}

test_wireless_needs_every_radio_blocked() {
    CURRENT_TEST="test_wireless_needs_every_radio_blocked"
    setup_test_root
    _write_radio wlp3s0 phy0 1 0
    assert_control "3.4.1" "PASS" "blocked via rfkill"
    _write_radio wlp4s0 phy1 0 1
    assert_control "3.4.1" "PASS" "blocked via rfkill"
    _write_radio wlp5s0 phy2 0 0
    assert_control "3.4.1" "FAIL" "wlp5s0"
}

test_loaded_protocol_module_fails_despite_modprobe_config() {
    CURRENT_TEST="test_loaded_protocol_module_fails_despite_modprobe_config"
    setup_test_root
    write_root_file "/proc/modules" "sctp 512000 2 - Live 0x0000000000000000"
    assert_control "3.4.3" "FAIL" "sctp module is currently loaded"
    assert_control "3.4.2" "PASS"
}

test_commented_protocol_blacklist_does_not_count() {
    CURRENT_TEST="test_commented_protocol_blacklist_does_not_count"
    setup_test_root
    write_root_file "/etc/modprobe.d/sctp.conf" "#blacklist sctp"
    assert_control "3.4.3" "FAIL"
}
