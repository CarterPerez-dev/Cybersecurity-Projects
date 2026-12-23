#!/usr/bin/env bash
# ©AngelaMos | 2026
# 03_network.sh
#
# Section 3 checks: Network Configuration
#
# Implements controls 3.1.1-3.4.5 auditing kernel network parameters,
# host firewall policy, and uncommon protocol modules. Sysctl checks
# cover IP forwarding, ICMP send_redirects, source routing acceptance,
# ICMP redirect acceptance, martian packet logging, broadcast ICMP
# ignore, bogus ICMP response ignore, reverse path filtering, TCP
# SYN cookies, and IPv6 router advertisement acceptance. Firewall
# checks verify iptables installation, default deny policies on
# INPUT/FORWARD/OUTPUT chains (from live iptables or the filter table
# of the rules.v4 file), and that every port other hosts can reach is
# named by an iptables rule for the same protocol. ip6tables is not
# read. Validates wireless interface disabling through rfkill and checks
# four uncommon protocol modules: DCCP, SCTP, RDS, and TIPC.
#
# How the kernel combines conf/all with an interface's own value decides
# which files a sysctl check reads. An interface set to 1 still sends
# and accepts redirects, and accepts router advertisements, when
# conf/all is 0, so 3.1.2, 3.1.4, and 3.2.6 read every interface.
# Source routes need both values, so conf/all = 0 is enough for 3.1.3.
# rp_filter uses the higher value, so for 3.2.4 an interface set to 2
# (loose) overrides conf/all = 1. lo carries no outside traffic and is
# left out. conf/default applies to interfaces created later.
#
# Connects to:
#   lib/registry.sh     - record_result for each control
#   lib/utils.sh        - get_sysctl, package_is_installed, file_exists,
#                         read_file, run_cmd, external_listeners,
#                         join_list
#   checks/00_shared.sh - _require_readable, _check_module_disabled

_check_conf_values_are_zero() {
    local id="$1"
    local pass_msg="$2"
    shift 2

    local status="$STATUS_PASS"
    local evidence="$pass_msg"
    local key="${1##*/}"
    local readable="false"
    local enabled=()
    local path value scope

    for path in "$@"; do
        [[ -r "$path" && "$path" != */lo/* ]] || continue
        readable="true"
        value=$(< "$path")
        [[ "$value" != "0" ]] || continue
        scope="${path##*/proc/sys/net/}"
        scope="${scope%/*}"
        enabled+=("${scope/\/conf\//.}=${value}")
    done

    if [[ "$readable" == "false" ]]; then
        status="$STATUS_SKIP"
        evidence="Unable to read ${key} sysctl values"
    elif (( ${#enabled[@]} > 0 )); then
        status="$STATUS_FAIL"
        evidence="${key}: $(join_list "${enabled[@]}") (expected 0)"
    fi

    record_result "$id" "$status" "$evidence"
}

check_3_1_1() {
    local id="3.1.1"
    local status="$STATUS_PASS"
    local evidence=""

    local value value_v6
    value=$(get_sysctl "net.ipv4.ip_forward") || true
    value_v6=$(get_sysctl "net.ipv6.conf.all.forwarding") || true

    if [[ -z "$value" ]]; then
        status="$STATUS_SKIP"
        evidence="Unable to read net.ipv4.ip_forward"
    elif [[ "$value" != "0" || "${value_v6:-0}" != "0" ]]; then
        status="$STATUS_FAIL"
        evidence="net.ipv4.ip_forward = ${value}, net.ipv6.conf.all.forwarding = ${value_v6:-unset} (expected 0)"
    else
        evidence="IP forwarding is disabled for IPv4 and IPv6"
    fi

    record_result "$id" "$status" "$evidence"
}

check_3_1_2() {
    _check_conf_values_are_zero "3.1.2" "Packet redirect sending disabled on every interface" \
        "${SYSROOT}"/proc/sys/net/ipv4/conf/*/send_redirects
}

check_3_1_3() {
    _check_conf_values_are_zero "3.1.3" "Source routed packets not accepted" \
        "${SYSROOT}"/proc/sys/net/ipv{4,6}/conf/{all,default}/accept_source_route
}

check_3_1_4() {
    _check_conf_values_are_zero "3.1.4" "ICMP redirects not accepted on any interface" \
        "${SYSROOT}"/proc/sys/net/ipv{4,6}/conf/*/accept_redirects
}

check_3_2_1() {
    local id="3.2.1"
    local status="$STATUS_PASS"
    local evidence=""

    local value
    value=$(get_sysctl "net.ipv4.conf.all.log_martians") || true

    if [[ -z "$value" ]]; then
        status="$STATUS_SKIP"
        evidence="Unable to read net.ipv4.conf.all.log_martians"
    elif [[ "$value" != "1" ]]; then
        status="$STATUS_FAIL"
        evidence="net.ipv4.conf.all.log_martians = ${value} (expected 1)"
    else
        evidence="Suspicious packets are logged (net.ipv4.conf.all.log_martians = 1)"
    fi

    record_result "$id" "$status" "$evidence"
}

check_3_2_2() {
    local id="3.2.2"
    local status="$STATUS_PASS"
    local evidence=""

    local value
    value=$(get_sysctl "net.ipv4.icmp_echo_ignore_broadcasts") || true

    if [[ -z "$value" ]]; then
        status="$STATUS_SKIP"
        evidence="Unable to read net.ipv4.icmp_echo_ignore_broadcasts"
    elif [[ "$value" != "1" ]]; then
        status="$STATUS_FAIL"
        evidence="net.ipv4.icmp_echo_ignore_broadcasts = ${value} (expected 1)"
    else
        evidence="Broadcast ICMP requests ignored (net.ipv4.icmp_echo_ignore_broadcasts = 1)"
    fi

    record_result "$id" "$status" "$evidence"
}

check_3_2_3() {
    local id="3.2.3"
    local status="$STATUS_PASS"
    local evidence=""

    local value
    value=$(get_sysctl "net.ipv4.icmp_ignore_bogus_error_responses") || true

    if [[ -z "$value" ]]; then
        status="$STATUS_SKIP"
        evidence="Unable to read net.ipv4.icmp_ignore_bogus_error_responses"
    elif [[ "$value" != "1" ]]; then
        status="$STATUS_FAIL"
        evidence="net.ipv4.icmp_ignore_bogus_error_responses = ${value} (expected 1)"
    else
        evidence="Bogus ICMP responses ignored (net.ipv4.icmp_ignore_bogus_error_responses = 1)"
    fi

    record_result "$id" "$status" "$evidence"
}

check_3_2_4() {
    local id="3.2.4"
    local status="$STATUS_PASS"
    local evidence=""

    local value path
    local loose=()
    value=$(get_sysctl "net.ipv4.conf.all.rp_filter") || true

    for path in "${SYSROOT}"/proc/sys/net/ipv4/conf/*/rp_filter; do
        [[ -r "$path" && "$path" != */lo/* && "$(< "$path")" == "2" ]] || continue
        path="${path%/*}"
        loose+=("${path##*/}")
    done

    if [[ -z "$value" ]]; then
        status="$STATUS_SKIP"
        evidence="Unable to read net.ipv4.conf.all.rp_filter"
    elif [[ "$value" != "1" ]]; then
        status="$STATUS_FAIL"
        evidence="net.ipv4.conf.all.rp_filter = ${value} (expected 1)"
    elif (( ${#loose[@]} > 0 )); then
        status="$STATUS_FAIL"
        evidence="Reverse Path Filtering is loose (rp_filter = 2) on: $(join_list "${loose[@]}")"
    else
        evidence="Reverse Path Filtering enabled (net.ipv4.conf.all.rp_filter = 1)"
    fi

    record_result "$id" "$status" "$evidence"
}

check_3_2_5() {
    local id="3.2.5"
    local status="$STATUS_PASS"
    local evidence=""

    local value
    value=$(get_sysctl "net.ipv4.tcp_syncookies") || true

    if [[ -z "$value" ]]; then
        status="$STATUS_SKIP"
        evidence="Unable to read net.ipv4.tcp_syncookies"
    elif [[ "$value" != "1" ]]; then
        status="$STATUS_FAIL"
        evidence="net.ipv4.tcp_syncookies = ${value} (expected 1)"
    else
        evidence="TCP SYN Cookies enabled (net.ipv4.tcp_syncookies = 1)"
    fi

    record_result "$id" "$status" "$evidence"
}

check_3_2_6() {
    _check_conf_values_are_zero "3.2.6" "IPv6 router advertisements not accepted on any interface" \
        "${SYSROOT}"/proc/sys/net/ipv6/conf/*/accept_ra
}

check_3_3_1() {
    local id="3.3.1"
    local status="$STATUS_PASS"
    local evidence=""

    if package_is_installed "iptables"; then
        evidence="iptables package is installed"
    elif file_exists "/usr/sbin/iptables"; then
        evidence="iptables binary found at /usr/sbin/iptables"
    else
        _require_readable "$id" "/usr/sbin/iptables" || return 0
        status="$STATUS_FAIL"
        evidence="iptables is not installed"
    fi

    record_result "$id" "$status" "$evidence"
}

_check_chain_policy() {
    local id="$1"
    local chain="$2"

    local status="$STATUS_PASS"
    local evidence=""
    local rules policy

    rules=$(run_cmd iptables -S || read_file "/etc/iptables/rules.v4") || true
    policy=$(awk -v chain="$chain" '
        /^\*/ { table = $1 }
        $1 == "-P" && $2 == chain { print $3 }
        $1 == ":" chain && table == "*filter" { print $2 }' <<< "$rules")

    if [[ -z "$policy" ]]; then
        _require_readable "$id" "/etc/iptables/rules.v4" || return 0
        status="$STATUS_SKIP"
        evidence="Unable to determine ${chain} chain policy"
    elif [[ "$policy" == "DROP" || "$policy" == "REJECT" ]]; then
        evidence="${chain} chain default policy is ${policy}"
    else
        status="$STATUS_FAIL"
        evidence="${chain} chain default policy is ${policy} (expected DROP or REJECT)"
    fi

    record_result "$id" "$status" "$evidence"
}

check_3_3_2() { _check_chain_policy "3.3.2" "INPUT"; }
check_3_3_3() { _check_chain_policy "3.3.3" "FORWARD"; }
check_3_3_4() { _check_chain_policy "3.3.4" "OUTPUT"; }

_ports_without_rule() {
    LISTENERS="$1" awk '
        function walk(chain,    i) {
            if (visited[chain]++) return
            for (i = 1; i <= rules[chain]; i++) inspect(rule[chain, i])
        }

        function inspect(text,    words, count, i, protocol, ports, target) {
            gsub(/"([^"\\]|\\.)*"/, "", text)
            count = split(text, words, " ")
            for (i = 3; i < count; i++) {
                if (words[i - 1] == "!") continue
                if (words[i] == "-p") protocol = words[i + 1]
                if (words[i] ~ /^--(dport|dports|ports)$/) ports = words[i + 1]
                if (words[i] == "-j" || words[i] == "-g") target = words[i + 1]
            }
            cover(protocol, ports)
            if (target in rules) walk(target)
        }

        function cover(protocol, ports,    list, count, i, j, range, socket) {
            count = split(ports, list, ",")
            for (i = 1; i <= count; i++) {
                if (split(list[i], range, ":") == 1) range[2] = range[1]
                for (j = 1; j <= total; j++) {
                    split(open[j], socket, " ")
                    if (socket[1] == protocol && socket[2] >= range[1] + 0 && socket[2] <= range[2] + 0) {
                        covered[j] = 1
                    }
                }
            }
        }

        $1 == "-A" { rule[$2, ++rules[$2]] = $0 }

        END {
            total = split(ENVIRON["LISTENERS"], open, "\n")
            walk("INPUT")
            for (j = 1; j <= total; j++) {
                if (j in covered) continue
                split(open[j], socket, " ")
                missing = missing (missing == "" ? "" : ", ") socket[2] "/" socket[1]
            }
            print missing
        }'
}

check_3_3_5() {
    local id="3.3.5"
    local status="$STATUS_PASS"
    local evidence="All open ports have matching iptables rules (ip6tables is not checked)"

    local listeners rules uncovered

    if [[ "$SYSROOT" != "/" ]]; then
        status="$STATUS_SKIP"
        evidence="Firewall rule coverage requires live system (test mode)"
    elif ! listeners=$(external_listeners); then
        status="$STATUS_SKIP"
        evidence="Unable to list listening sockets"
    elif [[ -z "$listeners" ]]; then
        evidence="No ports are open to other hosts"
    elif ! rules=$(run_cmd iptables -S); then
        status="$STATUS_SKIP"
        evidence="Unable to read iptables rules"
    else
        uncovered=$(_ports_without_rule "$listeners" <<< "$rules")
        if [[ -n "$uncovered" ]]; then
            status="$STATUS_FAIL"
            evidence="Open ports without firewall rules: ${uncovered}"
        fi
    fi

    record_result "$id" "$status" "$evidence"
}

check_3_4_1() {
    local id="3.4.1"
    local status="$STATUS_PASS"
    local evidence="No wireless interfaces detected"

    local interfaces="${SYSROOT}/sys/class/net"
    local active=""
    local blocked=""
    local path state

    for path in "$interfaces"/*; do
        [[ -e "${path}/wireless" || -e "${path}/phy80211" ]] || continue
        state=$(cat "$path"/phy80211/rfkill*/{soft,hard} 2>/dev/null) || true
        if [[ "$state" == *1* ]]; then
            blocked="${blocked:+${blocked}, }${path##*/}"
        else
            active="${active:+${active}, }${path##*/}"
        fi
    done

    if [[ ! -d "$interfaces" ]]; then
        status="$STATUS_SKIP"
        evidence="Wireless interface check requires live system (test mode)"
    elif [[ -n "$active" ]]; then
        status="$STATUS_FAIL"
        evidence="Active wireless interfaces found: ${active}"
    elif [[ -n "$blocked" ]]; then
        evidence="Wireless interfaces found but blocked via rfkill: ${blocked}"
    fi

    record_result "$id" "$status" "$evidence"
}

check_3_4_2() { _check_module_disabled "3.4.2" "dccp"; }
check_3_4_3() { _check_module_disabled "3.4.3" "sctp"; }
check_3_4_4() { _check_module_disabled "3.4.4" "rds"; }
check_3_4_5() { _check_module_disabled "3.4.5" "tipc"; }
