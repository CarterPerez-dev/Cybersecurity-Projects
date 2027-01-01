#!/usr/bin/env bash
# ©AngelaMos | 2026
# 02_services.sh
#
# Section 2 checks: Services
#
# Implements controls 2.1.1-2.2.16 verifying that unnecessary network
# services are not installed on the system. Checks legacy super-servers
# (xinetd, openbsd-inetd), graphical environment (X Window System),
# and fourteen network daemons: Avahi, CUPS, ISC DHCP, OpenLDAP, NFS,
# BIND DNS, vsftpd, Apache/nginx HTTP, Dovecot IMAP/POP3, Samba,
# Squid proxy, SNMP, and NIS. Each check uses package_is_installed
# with file_exists fallback for binary/config detection. Two files are
# no sign of the service and are left out: other packages install into
# /etc/xinetd.d, and /etc/samba/smb.conf comes with the Samba client.
# The MTA check (2.2.15) inspects Postfix inet_interfaces, Exim
# dc_local_interfaces, and port 25 listeners to verify local-only
# mail delivery. Also checks rsync daemon installation.
#
# Connects to:
#   lib/registry.sh     - record_result for each control
#   lib/utils.sh        - package_is_installed, file_exists, dir_exists,
#                         read_file, service_is_enabled,
#                         external_listeners
#   checks/00_shared.sh - _require_readable, _require_service_links

check_2_1_1() {
    local id="2.1.1"
    local status="$STATUS_PASS"
    local evidence=""
    local pkg="xinetd"

    if package_is_installed "$pkg"; then
        status="$STATUS_FAIL"
        evidence="${pkg} is installed"
    elif file_exists "/usr/sbin/xinetd" || file_exists "/etc/xinetd.conf"; then
        status="$STATUS_FAIL"
        evidence="${pkg} binary or configuration found"
    else
        _require_readable "$id" "/usr/sbin/xinetd" "/etc/xinetd.conf" || return 0
        evidence="${pkg} is not installed"
    fi

    record_result "$id" "$status" "$evidence"
}

check_2_1_2() {
    local id="2.1.2"
    local status="$STATUS_PASS"
    local evidence=""
    local pkg="openbsd-inetd"

    if package_is_installed "$pkg"; then
        status="$STATUS_FAIL"
        evidence="${pkg} is installed"
    elif file_exists "/etc/inetd.conf"; then
        status="$STATUS_FAIL"
        evidence="${pkg} configuration found at /etc/inetd.conf"
    else
        _require_readable "$id" "/etc/inetd.conf" || return 0
        evidence="${pkg} is not installed"
    fi

    record_result "$id" "$status" "$evidence"
}

check_2_2_1() {
    local id="2.2.1"
    local status="$STATUS_PASS"
    local evidence=""
    local pkg="xserver-xorg"

    if package_is_installed "$pkg"; then
        status="$STATUS_FAIL"
        evidence="${pkg} is installed"
    elif file_exists "/usr/bin/X" || file_exists "/usr/bin/Xorg"; then
        status="$STATUS_FAIL"
        evidence="X Window System binary found"
    else
        _require_readable "$id" "/usr/bin/X" "/usr/bin/Xorg" || return 0
        evidence="${pkg} is not installed"
    fi

    record_result "$id" "$status" "$evidence"
}

check_2_2_2() {
    local id="2.2.2"
    local status="$STATUS_PASS"
    local evidence=""
    local pkg="avahi-daemon"

    if package_is_installed "$pkg"; then
        status="$STATUS_FAIL"
        evidence="${pkg} is installed"
    elif file_exists "/usr/sbin/avahi-daemon" || file_exists "/etc/avahi/avahi-daemon.conf"; then
        status="$STATUS_FAIL"
        evidence="${pkg} binary or configuration found"
    else
        _require_readable "$id" "/usr/sbin/avahi-daemon" "/etc/avahi/avahi-daemon.conf" || return 0
        evidence="${pkg} is not installed"
    fi

    record_result "$id" "$status" "$evidence"
}

check_2_2_3() {
    local id="2.2.3"
    local status="$STATUS_PASS"
    local evidence=""
    local pkg="cups"

    if package_is_installed "$pkg"; then
        status="$STATUS_FAIL"
        evidence="${pkg} is installed"
    elif file_exists "/usr/sbin/cupsd" || file_exists "/etc/cups/cupsd.conf"; then
        status="$STATUS_FAIL"
        evidence="${pkg} binary or configuration found"
    else
        _require_readable "$id" "/usr/sbin/cupsd" "/etc/cups/cupsd.conf" || return 0
        evidence="${pkg} is not installed"
    fi

    record_result "$id" "$status" "$evidence"
}

check_2_2_4() {
    local id="2.2.4"
    local status="$STATUS_PASS"
    local evidence=""
    local pkg="isc-dhcp-server"

    if package_is_installed "$pkg"; then
        status="$STATUS_FAIL"
        evidence="${pkg} is installed"
    elif file_exists "/usr/sbin/dhcpd" || file_exists "/etc/dhcp/dhcpd.conf"; then
        status="$STATUS_FAIL"
        evidence="${pkg} binary or configuration found"
    else
        _require_readable "$id" "/usr/sbin/dhcpd" "/etc/dhcp/dhcpd.conf" || return 0
        evidence="${pkg} is not installed"
    fi

    record_result "$id" "$status" "$evidence"
}

check_2_2_5() {
    local id="2.2.5"
    local status="$STATUS_PASS"
    local evidence=""
    local pkg="slapd"

    if package_is_installed "$pkg"; then
        status="$STATUS_FAIL"
        evidence="${pkg} is installed"
    elif file_exists "/usr/sbin/slapd" || dir_exists "/etc/ldap/slapd.d"; then
        status="$STATUS_FAIL"
        evidence="${pkg} binary or configuration found"
    else
        _require_readable "$id" "/usr/sbin/slapd" "/etc/ldap/slapd.d" || return 0
        evidence="${pkg} is not installed"
    fi

    record_result "$id" "$status" "$evidence"
}

check_2_2_6() {
    local id="2.2.6"
    local status="$STATUS_PASS"
    local evidence=""
    local pkg="nfs-kernel-server"

    if package_is_installed "$pkg"; then
        status="$STATUS_FAIL"
        evidence="${pkg} is installed"
    elif file_exists "/usr/sbin/rpc.nfsd" || file_exists "/etc/exports"; then
        status="$STATUS_FAIL"
        evidence="${pkg} binary or configuration found"
    else
        _require_readable "$id" "/usr/sbin/rpc.nfsd" "/etc/exports" || return 0
        evidence="${pkg} is not installed"
    fi

    record_result "$id" "$status" "$evidence"
}

check_2_2_7() {
    local id="2.2.7"
    local status="$STATUS_PASS"
    local evidence=""
    local pkg="bind9"

    if package_is_installed "$pkg"; then
        status="$STATUS_FAIL"
        evidence="${pkg} is installed"
    elif file_exists "/usr/sbin/named" || file_exists "/etc/bind/named.conf"; then
        status="$STATUS_FAIL"
        evidence="${pkg} binary or configuration found"
    else
        _require_readable "$id" "/usr/sbin/named" "/etc/bind/named.conf" || return 0
        evidence="${pkg} is not installed"
    fi

    record_result "$id" "$status" "$evidence"
}

check_2_2_8() {
    local id="2.2.8"
    local status="$STATUS_PASS"
    local evidence=""
    local pkg="vsftpd"

    if package_is_installed "$pkg"; then
        status="$STATUS_FAIL"
        evidence="${pkg} is installed"
    elif file_exists "/usr/sbin/vsftpd" || file_exists "/etc/vsftpd.conf"; then
        status="$STATUS_FAIL"
        evidence="${pkg} binary or configuration found"
    else
        _require_readable "$id" "/usr/sbin/vsftpd" "/etc/vsftpd.conf" || return 0
        evidence="${pkg} is not installed"
    fi

    record_result "$id" "$status" "$evidence"
}

check_2_2_9() {
    local id="2.2.9"
    local status="$STATUS_PASS"
    local evidence=""
    local installed=""

    if package_is_installed "apache2"; then
        installed="apache2"
    elif package_is_installed "nginx"; then
        installed="nginx"
    elif file_exists "/usr/sbin/apache2" || file_exists "/etc/apache2/apache2.conf"; then
        installed="apache2"
    elif file_exists "/usr/sbin/nginx" || file_exists "/etc/nginx/nginx.conf"; then
        installed="nginx"
    fi

    if [[ -n "$installed" ]]; then
        status="$STATUS_FAIL"
        evidence="${installed} is installed"
    else
        _require_readable "$id" "/usr/sbin/apache2" "/etc/apache2/apache2.conf" \
            "/usr/sbin/nginx" "/etc/nginx/nginx.conf" || return 0
        evidence="No HTTP server is installed"
    fi

    record_result "$id" "$status" "$evidence"
}

check_2_2_10() {
    local id="2.2.10"
    local status="$STATUS_PASS"
    local evidence=""
    local installed=""

    if package_is_installed "dovecot-imapd"; then
        installed="dovecot-imapd"
    fi

    if package_is_installed "dovecot-pop3d"; then
        if [[ -n "$installed" ]]; then
            installed="${installed} and dovecot-pop3d"
        else
            installed="dovecot-pop3d"
        fi
    fi

    if [[ -z "$installed" ]]; then
        if file_exists "/usr/sbin/dovecot" || file_exists "/etc/dovecot/dovecot.conf"; then
            installed="dovecot"
        fi
    fi

    if [[ -n "$installed" ]]; then
        status="$STATUS_FAIL"
        evidence="${installed} is installed"
    else
        _require_readable "$id" "/usr/sbin/dovecot" "/etc/dovecot/dovecot.conf" || return 0
        evidence="No IMAP or POP3 server is installed"
    fi

    record_result "$id" "$status" "$evidence"
}

check_2_2_11() {
    local id="2.2.11"
    local status="$STATUS_PASS"
    local evidence=""
    local pkg="samba"

    if package_is_installed "$pkg"; then
        status="$STATUS_FAIL"
        evidence="${pkg} is installed"
    elif file_exists "/usr/sbin/smbd"; then
        status="$STATUS_FAIL"
        evidence="${pkg} binary found at /usr/sbin/smbd"
    else
        _require_readable "$id" "/usr/sbin/smbd" || return 0
        evidence="${pkg} is not installed"
    fi

    record_result "$id" "$status" "$evidence"
}

check_2_2_12() {
    local id="2.2.12"
    local status="$STATUS_PASS"
    local evidence=""
    local pkg="squid"

    if package_is_installed "$pkg"; then
        status="$STATUS_FAIL"
        evidence="${pkg} is installed"
    elif file_exists "/usr/sbin/squid" || file_exists "/etc/squid/squid.conf"; then
        status="$STATUS_FAIL"
        evidence="${pkg} binary or configuration found"
    else
        _require_readable "$id" "/usr/sbin/squid" "/etc/squid/squid.conf" || return 0
        evidence="${pkg} is not installed"
    fi

    record_result "$id" "$status" "$evidence"
}

check_2_2_13() {
    local id="2.2.13"
    local status="$STATUS_PASS"
    local evidence=""
    local pkg="snmpd"

    if package_is_installed "$pkg"; then
        status="$STATUS_FAIL"
        evidence="${pkg} is installed"
    elif file_exists "/usr/sbin/snmpd" || file_exists "/etc/snmp/snmpd.conf"; then
        status="$STATUS_FAIL"
        evidence="${pkg} binary or configuration found"
    else
        _require_readable "$id" "/usr/sbin/snmpd" "/etc/snmp/snmpd.conf" || return 0
        evidence="${pkg} is not installed"
    fi

    record_result "$id" "$status" "$evidence"
}

check_2_2_14() {
    local id="2.2.14"
    local status="$STATUS_PASS"
    local evidence=""
    local pkg="nis"

    if package_is_installed "$pkg"; then
        status="$STATUS_FAIL"
        evidence="${pkg} is installed"
    elif file_exists "/usr/sbin/ypserv" || file_exists "/etc/yp.conf"; then
        status="$STATUS_FAIL"
        evidence="${pkg} binary or configuration found"
    else
        _require_readable "$id" "/usr/sbin/ypserv" "/etc/yp.conf" || return 0
        evidence="${pkg} is not installed"
    fi

    record_result "$id" "$status" "$evidence"
}

_only_loopback() {
    local loopback='127\.[0-9.]+|::1'
    local addresses=()
    local address

    read -ra addresses <<< "${1//[;,]/ }"
    (( ${#addresses[@]} > 0 )) || return 1

    for address in "${addresses[@]}"; do
        [[ "$address" =~ ^(${loopback}|\[(${loopback})\](:[0-9]+)?|localhost|loopback-only)$ ]] || return 1
    done
}

check_2_2_15() {
    local id="2.2.15"
    local status="$STATUS_PASS"
    local evidence=""

    local listeners
    local listeners_known="true"
    listeners=$(external_listeners) || listeners_known="false"

    if grep -qx "tcp 25" <<< "$listeners"; then
        status="$STATUS_FAIL"
        evidence="MTA is listening on non-loopback interface on port 25"
        record_result "$id" "$status" "$evidence"
        return
    fi

    _require_readable "$id" "/etc/postfix/main.cf" || return 0

    local main_cf
    main_cf=$(read_file "/etc/postfix/main.cf") || true

    if [[ -n "$main_cf" ]]; then
        local inet_interfaces
        inet_interfaces=$(sed -nE 's/^\s*inet_interfaces\s*=\s*//p' <<< "$main_cf" | tail -1)

        if [[ -z "$inet_interfaces" ]]; then
            status="$STATUS_FAIL"
            evidence="Postfix inet_interfaces not configured (defaults to all)"
        elif _only_loopback "$inet_interfaces"; then
            evidence="Postfix configured for local-only (inet_interfaces = ${inet_interfaces})"
        else
            status="$STATUS_FAIL"
            evidence="Postfix inet_interfaces = ${inet_interfaces} (expected loopback-only or localhost)"
        fi

        record_result "$id" "$status" "$evidence"
        return
    fi

    _require_readable "$id" "/etc/exim4/update-exim4.conf.conf" || return 0

    local exim_conf
    exim_conf=$(read_file "/etc/exim4/update-exim4.conf.conf") || true

    if [[ -n "$exim_conf" ]]; then
        local listen_addrs
        listen_addrs=$(sed -nE 's/^\s*dc_local_interfaces=//p' <<< "$exim_conf" | tail -1 | tr -d "\"'")

        if [[ -z "$listen_addrs" ]]; then
            status="$STATUS_FAIL"
            evidence="Exim dc_local_interfaces is empty (listens on every interface)"
        elif _only_loopback "$listen_addrs"; then
            evidence="Exim configured for local-only (dc_local_interfaces = ${listen_addrs})"
        else
            status="$STATUS_FAIL"
            evidence="Exim dc_local_interfaces = ${listen_addrs} (expected 127.0.0.1 ; ::1)"
        fi

        record_result "$id" "$status" "$evidence"
        return
    fi

    if [[ "$listeners_known" == "true" ]]; then
        evidence="Port 25 is not reachable from other hosts"
    elif file_exists "/usr/sbin/sendmail" || file_exists "/usr/lib/sendmail"; then
        status="$STATUS_WARN"
        evidence="sendmail comes from a mail server other than Postfix or Exim (its configuration is not checked)"
    elif [[ "$SYSROOT" == "/" ]]; then
        status="$STATUS_SKIP"
        evidence="Unable to list listening sockets"
    else
        _require_readable "$id" "/usr/sbin/sendmail" "/usr/lib/sendmail" || return 0
        evidence="No MTA found"
    fi

    record_result "$id" "$status" "$evidence"
}

check_2_2_16() {
    local id="2.2.16"
    local status="$STATUS_PASS"
    local evidence=""
    local pkg="rsync"

    if package_is_installed "$pkg"; then
        status="$STATUS_FAIL"
        evidence="${pkg} is installed"
    elif service_is_enabled "rsync"; then
        status="$STATUS_FAIL"
        evidence="rsync service is enabled"
    elif file_exists "/usr/bin/rsync" && file_exists "/etc/rsyncd.conf"; then
        status="$STATUS_FAIL"
        evidence="${pkg} binary and daemon configuration found"
    else
        _require_service_links "$id" || return 0
        _require_readable "$id" "/usr/bin/rsync" "/etc/rsyncd.conf" || return 0
        evidence="${pkg} is not installed"
    fi

    record_result "$id" "$status" "$evidence"
}
