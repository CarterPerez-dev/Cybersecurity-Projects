#!/usr/bin/env bash
# ©AngelaMos | 2026
# test_remediation.sh
#
# Tests for the fixes that a report prints next to a failed control
#
# Builds a test root in which a control fails, applies the printed fix
# to it, and runs the control again. The fix runs in a shell of its own
# whose PATH holds two kinds of commands: the tools in REAL_TOOLS, which
# only touch the files they are given, and stand-ins for everything that
# would change the machine the tests run on. A command that is neither
# is simply not found. _in_test_root moves the paths outside quotes into
# the test root, so a rule written below it still names /etc/passwd.
# Nothing here proves the fixes of the controls in NOT_REPRODUCIBLE:
# ownership, modes, and open ports need a live system, and
# test_05_access_password.sh covers the two fixes for PAM.
#
# PACKAGE_FILES lists which Debian 12 package owns the files that the
# controls look for (prelink was last in Debian 10). As with the real
# apt-get, remove leaves the configuration behind and purge does not,
# except for files that an administrator wrote, such as an inetd.conf
# that names a service.
#
# A reboot keeps only what a fix wrote to a file. _boot_sysctls reads
# /etc/sysctl.d as systemd-sysctl does, in the order of the file names.
# /etc/sysctl.conf is linked there as on Debian 12 and asks for the
# values that make the controls fail. _boot_tmp mounts the first /tmp
# entry in fstab, because systemd ignores any other.
#
# Connects to:
#   controls/registry_data.sh - CTRL_REMEDIATION under test
#   checks/*.sh               - decide whether a fix has worked
#   tests/test_helpers.sh     - setup_test_root, write_root_file,
#                                stub_command, assert_control,
#                                assert_equals, assert_contains,
#                                assert_missing

declare -gr REAL_TOOLS="awk cat chmod cp grep mkdir paste rm sed sh sort tail tee tr"
declare -gr LOADED_MODULES="cramfs freevxfs jffs2 hfs hfsplus squashfs udf vfat dccp sctp rds tipc"

declare -gr NOT_REPRODUCIBLE=" 1.4.2 3.3.5 5.1.2 5.1.3 5.1.4 5.2.1 5.2.3 5.3.1 5.5.1 6.1.1 6.1.2 6.1.3 6.1.4 6.1.5 "

declare -gr PACKAGE_FILES="\
1.5.3|prelink|program|/usr/sbin/prelink
2.1.1|xinetd|program|/usr/sbin/xinetd
2.1.1|xinetd|config|/etc/xinetd.conf
2.1.2|openbsd-inetd|program|/usr/sbin/inetd
2.1.2|-|written|/etc/inetd.conf
2.2.1|xserver-xorg-core|program|/usr/bin/Xorg
2.2.2|avahi-daemon|program|/usr/sbin/avahi-daemon
2.2.2|avahi-daemon|config|/etc/avahi/avahi-daemon.conf
2.2.3|cups-daemon|program|/usr/sbin/cupsd
2.2.3|cups-daemon|config|/etc/cups/cupsd.conf
2.2.4|isc-dhcp-server|program|/usr/sbin/dhcpd
2.2.4|isc-dhcp-server|config|/etc/dhcp/dhcpd.conf
2.2.5|slapd|program|/usr/sbin/slapd
2.2.5|slapd|config|/etc/ldap/slapd.d/cn=config.ldif
2.2.6|nfs-kernel-server|program|/usr/sbin/rpc.nfsd
2.2.6|nfs-kernel-server|config|/etc/exports
2.2.7|bind9|program|/usr/sbin/named
2.2.7|bind9|config|/etc/bind/named.conf
2.2.8|vsftpd|program|/usr/sbin/vsftpd
2.2.8|vsftpd|config|/etc/vsftpd.conf
2.2.9|apache2-bin|program|/usr/sbin/apache2
2.2.9|apache2|config|/etc/apache2/apache2.conf
2.2.9|nginx|program|/usr/sbin/nginx
2.2.9|nginx-common|config|/etc/nginx/nginx.conf
2.2.10|dovecot-core|program|/usr/sbin/dovecot
2.2.10|dovecot-core|config|/etc/dovecot/dovecot.conf
2.2.11|samba|program|/usr/sbin/smbd
2.2.11|samba-common|config|/etc/samba/smb.conf
2.2.12|squid|program|/usr/sbin/squid
2.2.12|squid|config|/etc/squid/squid.conf
2.2.12|squid-openssl|program|/usr/sbin/squid
2.2.12|squid-openssl|config|/etc/squid/squid.conf
2.2.13|snmpd|program|/usr/sbin/snmpd
2.2.13|snmpd|config|/etc/snmp/snmpd.conf
2.2.14|ypserv|program|/usr/sbin/ypserv
2.2.14|ypbind-mt|config|/etc/yp.conf
2.2.16|rsync|program|/usr/bin/rsync
2.2.16|-|written|/etc/rsyncd.conf
3.3.1|iptables|wanted|/usr/sbin/iptables
4.1.1|auditd|wanted|/usr/sbin/auditd
4.2.1|rsyslog|wanted|/usr/sbin/rsyslogd"

# shellcheck disable=SC2016 # the variables belong to the generated scripts
_write_stand_ins() {
    local tool

    stub_command systemctl 'links="$ROOT/etc/systemd/system/multi-user.target.wants"
action=$1
shift
for unit; do
    case "$action" in
        enable) mkdir -p "$links" && : > "$links/$unit.service" ;;
        revert) rm -rf "$ROOT/etc/systemd/system/$unit" "$ROOT/etc/systemd/system/$unit.d" ;;
    esac
done'
    stub_command apt-get 'action=$1
shift
for name; do
    while IFS="|" read -r id package kind path; do
        case "$package" in $name) ;; *) continue ;; esac
        case "$action $kind" in
            "install wanted") mkdir -p "$ROOT${path%/*}" && : > "$ROOT$path" ;;
            "remove program" | "purge program") rm -f "$ROOT$path" ;;
            "purge config") rm -rf "$ROOT${path%/*.ldif}" ;;
        esac
    done < "$ROOT/packages"
done'
    stub_command sysctl 'for setting; do
    case "$setting" in
        *=*) echo "${setting#*=}" > "$ROOT/proc/sys/$(echo "${setting%%=*}" | tr . /)" ;;
    esac
done'
    stub_command mount 'options=$(awk "\$2 == \"/tmp\" { print \$4 }" "$ROOT/etc/fstab")
case "$*" in
    /tmp) echo "tmpfs /tmp tmpfs $options 0 0" >> "$ROOT/proc/mounts" ;;
    "-o remount,"*) sed -i "s/^\(tmpfs .tmp tmpfs [^ ]*\)/\1,${2#remount,}/" "$ROOT/proc/mounts" ;;
esac'
    stub_command iptables 'case " $* " in
    *CHANGE_ME*) echo "unknown protocol \"change_me\" specified" >&2; exit 2 ;;
esac
echo "$*" >> "$ROOT/iptables.log"
[ "$1" != -P ] || sed -i "s/^:$2 [A-Z]*/:$2 $3/" "$ROOT/etc/iptables/rules.v4"'
    stub_command usermod '[ "$2" -gt 0 ] && grep -q "^$3:" "$ROOT/etc/passwd" \
    && sed -i "s/^$3:x:[0-9]*:/$3:x:$2:/" "$ROOT/etc/passwd"'
    stub_command groupmod '[ "$2" -gt 0 ] && grep -q "^$3:" "$ROOT/etc/group" \
    && sed -i "s/^$3:x:[0-9]*:/$3:x:$2:/" "$ROOT/etc/group"'
    stub_command pwck 'awk -F: "!seen[\$1]++" "$ROOT/etc/passwd" > "$ROOT/checked"
cp "$ROOT/checked" "$ROOT/etc/passwd"'
    stub_command update-grub 'sh "$ROOT/etc/grub.d/40_custom" > "$ROOT/boot/grub/grub.cfg"'
    stub_command postconf 'sed -i "/^inet_interfaces/d" "$ROOT/etc/postfix/main.cf"
echo "$2" >> "$ROOT/etc/postfix/main.cf"'
    stub_command rfkill 'for state in "$ROOT"/sys/class/ieee80211/*/rfkill*/soft; do echo 1 > "$state"; done'
    stub_command id '[ "$1" = alice ]'
    stub_command modprobe '[ "$1" != -r ] || sed -i "/^$2 /d" "$ROOT/proc/modules"'
    stub_command sshd '[ "$1" != -T ] || cat "$ROOT/sshd-settings"'
    stub_command grub-mkpasswd-pbkdf2 'printf "Enter password: \nReenter password: \n"
echo "PBKDF2 hash of your password is grub.pbkdf2.sha512.10000.503AFA59.B3D2C1"'
    for tool in augenrules passwd prelink update-exim4.conf; do
        stub_command "$tool" "exit 0"
    done

    PATH="$ORIGINAL_PATH"
    for tool in $REAL_TOOLS; do
        ln -s "$(command -v "$tool")" "${TEST_ROOT}/stub-bin/${tool}"
    done
}

_in_test_root() {
    local rest="$1"
    local moved="" quote="" before=" "
    local character

    while [[ -n "$rest" ]]; do
        character="${rest:0:1}"
        if [[ -n "$quote" ]]; then
            [[ "$character" != "$quote" ]] || quote=""
        elif [[ "$character" == [\'\"] ]]; then
            quote="$character"
        elif [[ "$character$before" == "/ " && "$rest" != /dev/* && "$rest" != "/tmp" ]]; then
            moved+="$TEST_ROOT"
        fi
        moved+="$character"
        before="$character"
        rest="${rest:1}"
    done
    echo "$moved"
}

_apply_fix() {
    local fix="${CTRL_REMEDIATION[$1]}"
    local answer

    for answer in ${2:-}; do
        fix="${fix/CHANGE_ME/$answer}"
    done
    FIX_STATUS=0
    ROOT="$TEST_ROOT" PATH="${TEST_ROOT}/stub-bin" "$BASH" -c "$(_in_test_root "$fix")" \
        > "${TEST_ROOT}/fix.log" 2>&1 < /dev/null || FIX_STATUS=$?
}

_answers_for() {
    case "$1" in
        5.2.2) echo "alice" ;;
        6.2.1) echo "copy 1001" ;;
        6.2.2) echo "copy 51" ;;
        6.2.4) echo "admin 1002" ;;
    esac
}

_failing_root() {
    local control="$1"
    local id kind path module
    local account="test:x:1000:1000::/home/test:/bin/bash"

    setup_test_root "fixtures_fail"
    _write_stand_ins
    printf '%s\n' "$PACKAGE_FILES" > "${TEST_ROOT}/packages"
    mkdir -p "${TEST_ROOT}"/etc/{apt/trusted.gpg.d,audit/rules.d,grub.d,sysctl.d} "${TEST_ROOT}/boot/grub"
    ln -s ../sysctl.conf "${TEST_ROOT}/etc/sysctl.d/99-sysctl.conf"

    while IFS='|' read -r id _ kind path; do
        [[ "$id" == "$control" && "$kind" != "wanted" ]] || continue
        write_root_file "$path" ""
    done <<< "$PACKAGE_FILES"

    case "$control" in
        1.1.* | 3.4.[2-5])
            for module in $LOADED_MODULES; do
                echo "${module} 16384 0 - Live 0x0000000000000000"
            done > "${TEST_ROOT}/proc/modules" ;;
        1.2.1)
            write_root_file "/proc/mounts" "/dev/sda1 / ext4 rw,relatime 0 0" ;;
        1.2.[234])
            write_root_file "/etc/fstab" "tmpfs /tmp tmpfs defaults 0 0"
            write_root_file "/proc/mounts" "tmpfs /tmp tmpfs rw,relatime 0 0" ;;
        1.3.2)
            write_root_file "/usr/share/keyrings/debian-archive-keyring.gpg" "keys" ;;
        1.4.1)
            write_root_file "/etc/grub.d/10_linux" 'CLASS="--class gnu-linux --class gnu --class os"'
            write_root_file "/etc/grub.d/40_custom" "#!/bin/sh\nexec tail -n +3 \$0\n# custom menu entries" ;;
        1.4.3)
            write_root_file "/usr/lib/systemd/system/rescue.service" "ExecStart=-/usr/lib/systemd/systemd-sulogin-shell rescue"
            write_root_file "/etc/systemd/system/rescue.service.d/shell.conf" "ExecStart=\nExecStart=-/bin/bash" ;;
        3.1.1)
            write_root_file "/proc/sys/net/ipv6/conf/all/forwarding" "1" ;;
        3.1.2)
            write_root_file "/proc/sys/net/ipv4/conf/eth0/send_redirects" "1" ;;
        3.1.3)
            write_root_file "/proc/sys/net/ipv6/conf/all/accept_source_route" "1" ;;
        3.1.4)
            write_root_file "/proc/sys/net/ipv4/conf/eth0/accept_redirects" "1"
            write_root_file "/proc/sys/net/ipv6/conf/eth0/accept_redirects" "1" ;;
        3.2.4)
            write_root_file "/proc/sys/net/ipv4/conf/eth0/rp_filter" "2" ;;
        3.2.6)
            write_root_file "/proc/sys/net/ipv6/conf/eth0/accept_ra" "1" ;;
        3.3.[234])
            write_root_file "/sshd-settings" "port 22\nlistenaddress [::]:22\nlistenaddress 0.0.0.0:22"
            write_root_file "/etc/iptables/rules.v4" "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT" ;;
        3.4.1)
            write_root_file "/sys/class/ieee80211/phy0/rfkill0/soft" "0"
            mkdir -p "${TEST_ROOT}/sys/class/net/wlp3s0"
            ln -s ../../ieee80211/phy0 "${TEST_ROOT}/sys/class/net/wlp3s0/phy80211" ;;
        4.1.3)
            write_root_file "/etc/default/grub" 'GRUB_CMDLINE_LINUX="quiet audit=0"' ;;
        4.1.4)
            write_root_file "/etc/default/grub" 'GRUB_CMDLINE_LINUX="quiet audit_backlog_limit=64"' ;;
        4.2.3)
            write_root_file "/etc/rsyslog.conf" "*.* /var/log/syslog\n\$filecreatemode 0640" ;;
        5.2.*)
            write_root_file "/etc/ssh/sshd_config.d/50-cloud.conf" "$(< "${TEST_ROOT}/etc/ssh/sshd_config")"
            write_root_file "/etc/ssh/sshd_config" "Include /etc/ssh/sshd_config.d/*.conf\nMatch User backup\n  PermitTTY no" ;;
        6.2.1)
            write_root_file "/etc/passwd" "${account}\n${account/test/copy}" ;;
        6.2.2)
            write_root_file "/etc/group" "staff:x:50:\ncopy:x:50:" ;;
        6.2.3)
            write_root_file "/etc/passwd" "${account}\n${account/1000/1001}" ;;
    esac
}

_boot_sysctls() {
    local LC_ALL=C
    local file key value path

    for file in "${TEST_ROOT}"/etc/sysctl.d/*.conf; do
        while IFS=$' \t=' read -r key value; do
            # shellcheck disable=SC2231 # the key may hold a pattern
            for path in "${TEST_ROOT}/proc/sys/"${key//.//}; do
                [[ ! -f "$path" ]] || echo "$value" > "$path"
            done
        done < "$file"
    done
}

_boot_tmp() {
    awk '$1 !~ /^#/ && $2 == "/tmp" && !found++' "${TEST_ROOT}/etc/fstab" > "${TEST_ROOT}/proc/mounts"
}

test_printed_fixes_make_their_control_pass() {
    local id
    for id in "${REGISTERED_IDS[@]}"; do
        [[ "$NOT_REPRODUCIBLE" != *" ${id} "* ]] || continue
        CURRENT_TEST="test_printed_fixes_make_their_control_pass (${id})"
        _failing_root "$id"
        assert_control "$id" "FAIL"
        _apply_fix "$id" "$(_answers_for "$id")"
        assert_control "$id" "PASS"
    done
}

test_printed_fixes_change_nothing_before_they_are_edited() {
    local id before
    for id in "${REGISTERED_IDS[@]}"; do
        [[ "${CTRL_REMEDIATION[$id]}" == *CHANGE_ME* ]] || continue
        CURRENT_TEST="test_printed_fixes_change_nothing_before_they_are_edited (${id})"
        _failing_root "$id"
        before=$(grep -r "" "${TEST_ROOT}/etc" | sort)
        _apply_fix "$id"
        assert_equals "files" "$before" "$(grep -r "" "${TEST_ROOT}/etc" | sort)"
        assert_equals "stopped" "yes" "$( (( FIX_STATUS == 0 )) || echo yes)"
    done
}

test_vfat_fix_spares_a_machine_that_needs_vfat() {
    local path content

    while IFS='|' read -r path content; do
        CURRENT_TEST="test_vfat_fix_spares_a_machine_that_needs_vfat (${path})"
        _failing_root "1.1.8"
        write_root_file "$path" "$content"
        _apply_fix "1.1.8"
        assert_equals "stopped" "yes" "$( (( FIX_STATUS == 0 )) || echo yes)"
        assert_missing "${TEST_ROOT}/etc/modprobe.d/vfat.conf"
        assert_contains "message" "vfat" "$(< "${TEST_ROOT}/fix.log")"
    done <<'CASES'
/sys/firmware/efi/fw_platform_size|64
/proc/mounts|/dev/sda1 /boot/efi vfat rw,relatime,fmask=0077 0 0
/etc/fstab|/dev/sda2 / ext4 defaults 0 1\nUUID=1B2C-3D4E /boot/efi vfat umask=0077 0 1
CASES

    CURRENT_TEST="test_vfat_fix_spares_a_machine_that_needs_vfat (entry in a comment)"
    _failing_root "1.1.8"
    write_root_file "/etc/fstab" "/dev/sda2 / ext4 defaults 0 1\n#/dev/sdb1 /media/usb vfat noauto 0 0"
    _apply_fix "1.1.8"
    assert_control "1.1.8" "PASS"
}

test_tmp_fixes_last_beyond_a_reboot() {
    local id
    for id in 1.2.1 1.2.2 1.2.3 1.2.4; do
        CURRENT_TEST="test_tmp_fixes_last_beyond_a_reboot (${id})"
        _failing_root "$id"
        _apply_fix "$id"
        _boot_tmp
        assert_control "$id" "PASS"
    done

    for id in 1.2.2 1.2.3 1.2.4; do
        CURRENT_TEST="test_tmp_fixes_last_beyond_a_reboot (${id}, indented fstab entry)"
        _failing_root "$id"
        write_root_file "/etc/fstab" "  # tmpfs /tmp tmpfs defaults 0 0\n \ttmpfs /tmp tmpfs defaults 0 0"
        _apply_fix "$id"
        _boot_tmp
        assert_control "$id" "PASS"
    done

    CURRENT_TEST="test_tmp_fixes_last_beyond_a_reboot (/tmp without an fstab entry)"
    _failing_root "1.2.2"
    write_root_file "/etc/fstab" "/dev/sda1 / ext4 defaults 0 1"
    _apply_fix "1.2.2"
    assert_control "1.2.2" "PASS"
    _boot_tmp
    for id in 1.2.1 1.2.2 1.2.3 1.2.4; do
        assert_control "$id" "PASS"
    done
}

test_sysctl_fixes_last_beyond_a_reboot() {
    local id
    for id in 1.5.1 1.5.2 3.1.{1..4} 3.2.{1..6}; do
        CURRENT_TEST="test_sysctl_fixes_last_beyond_a_reboot (${id})"
        _failing_root "$id"
        cp -R "${TEST_ROOT}/proc" "${TEST_ROOT}/proc-at-boot"
        _apply_fix "$id"
        rm -r "${TEST_ROOT}/proc"
        mv "${TEST_ROOT}/proc-at-boot" "${TEST_ROOT}/proc"
        _boot_sysctls
        assert_control "$id" "PASS"
    done
}

test_local_mail_fix_covers_exim() {
    CURRENT_TEST="test_local_mail_fix_covers_exim"
    _failing_root "2.2.15"
    rm -r "${TEST_ROOT}/etc/postfix" "${TEST_ROOT}/stub-bin/postconf"
    write_root_file "/etc/exim4/update-exim4.conf.conf" "dc_local_interfaces=''"
    assert_control "2.2.15" "FAIL" "Exim"
    _apply_fix "2.2.15"
    assert_control "2.2.15" "PASS" "Exim"
}

test_proxy_fix_covers_the_openssl_build_of_squid() {
    CURRENT_TEST="test_proxy_fix_covers_the_openssl_build_of_squid"
    _failing_root "2.2.12"
    grep -v "|squid|" <<< "$PACKAGE_FILES" > "${TEST_ROOT}/packages"
    _apply_fix "2.2.12"
    assert_control "2.2.12" "PASS"
}

test_kernel_parameter_fixes_extend_the_command_line() {
    local line

    while IFS= read -r line; do
        CURRENT_TEST="test_kernel_parameter_fixes_extend_the_command_line (${line})"
        _failing_root "4.1.3"
        write_root_file "/etc/default/grub" "$line"
        _apply_fix "4.1.3"
        assert_control "4.1.3" "PASS"
        _apply_fix "4.1.4"
        assert_control "4.1.3" "PASS"
        assert_control "4.1.4" "PASS"
        # shellcheck disable=SC2016 # the variable belongs to the sourced file
        assert_equals "parameters that grub-mkconfig reads" "quiet audit=1 audit_backlog_limit=8192" \
            "$(sh -c '. "$1"; echo $GRUB_CMDLINE_LINUX' sh "${TEST_ROOT}/etc/default/grub")"
    done <<'CASES'
GRUB_CMDLINE_LINUX="quiet"
GRUB_CMDLINE_LINUX='quiet'
GRUB_CMDLINE_LINUX=quiet
GRUB_CMDLINE_LINUX="audit=0"\nGRUB_CMDLINE_LINUX="quiet"
CASES

    CURRENT_TEST="test_kernel_parameter_fixes_extend_the_command_line (no GRUB_CMDLINE_LINUX)"
    _failing_root "4.1.3"
    write_root_file "/etc/default/grub" "GRUB_TIMEOUT=5"
    _apply_fix "4.1.4"
    _apply_fix "4.1.3"
    assert_control "4.1.3" "PASS"
    assert_control "4.1.4" "PASS"
}

test_password_age_fixes_add_a_missing_keyword() {
    local id
    for id in 5.4.1 5.4.2 5.4.3; do
        CURRENT_TEST="test_password_age_fixes_add_a_missing_keyword (${id})"
        _failing_root "$id"
        write_root_file "/etc/login.defs" "UID_MIN 1000"
        assert_control "$id" "FAIL" "not set"
        _apply_fix "$id"
        assert_control "$id" "PASS"
    done
}

test_audit_fixes_load_their_rules_for_both_architectures() {
    local id rules
    for id in 4.1.{5..14}; do
        CURRENT_TEST="test_audit_fixes_load_their_rules_for_both_architectures (${id})"
        _failing_root "$id"
        # shellcheck disable=SC2016 # $ROOT belongs to the generated stub
        stub_command augenrules 'echo "$*" > "$ROOT/augenrules.log"'
        PATH="$ORIGINAL_PATH"
        _apply_fix "$id"
        rules="${TEST_ROOT}/etc/audit/rules.d/cisaudit.rules"
        assert_equals "augenrules" "--load" "$(cat "${TEST_ROOT}/augenrules.log" 2>&1)"
        assert_equals "rules for 32-bit calls" \
            "$(grep -c "arch=b64" "$rules" || true)" "$(grep -c "arch=b32" "$rules" || true)"
    done
}

test_ssh_fixes_together_leave_the_administrator_in() {
    CURRENT_TEST="test_ssh_fixes_together_leave_the_administrator_in"
    local id
    _failing_root "5.2.2"
    write_root_file "/etc/ssh/sshd_config" "Include /etc/ssh/sshd_config.d/*.conf\n#AllowUsers bob\n#PermitRootLogin prohibit-password"
    for id in 5.2.2 5.2.4 5.2.5 5.2.6 5.2.7 5.2.8 5.2.9 5.2.1{0..4}; do
        _apply_fix "$id" "$(_answers_for "$id")"
        assert_control "$id" "PASS"
    done
    SSHD_SETTINGS=$(_sshd_settings)
    assert_equals "AllowUsers" "alice" "$(_sshd_value AllowUsers)"
    assert_equals "PermitRootLogin" "no" "$(_sshd_value PermitRootLogin)"
}

test_firewall_fixes_keep_ssh_open() {
    CURRENT_TEST="test_firewall_fixes_keep_ssh_open"
    local accept_replies="-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
    _failing_root "3.3.2"
    _apply_fix "3.3.2"
    assert_equals "INPUT rules" "-A INPUT -i lo -j ACCEPT
-A INPUT ${accept_replies}
-A INPUT -p tcp -m multiport --dports 22 -j ACCEPT
-P INPUT DROP" "$(< "${TEST_ROOT}/iptables.log")"

    _failing_root "3.3.2"
    rm "${TEST_ROOT}/stub-bin/sshd"
    _apply_fix "3.3.2"
    assert_contains "INPUT rules without sshd" "--dports 22 -j ACCEPT" "$(< "${TEST_ROOT}/iptables.log")"

    _failing_root "3.3.4"
    _apply_fix "3.3.4"
    assert_equals "OUTPUT rules" "-A OUTPUT -o lo -j ACCEPT
-A OUTPUT ${accept_replies}
-A OUTPUT -m conntrack --ctstate NEW -j ACCEPT
-P OUTPUT DROP" "$(< "${TEST_ROOT}/iptables.log")"
}

test_input_fix_allows_every_port_sshd_listens_on() {
    local ports settings

    while IFS='|' read -r ports settings; do
        CURRENT_TEST="test_input_fix_allows_every_port_sshd_listens_on (${settings})"
        _failing_root "3.3.2"
        write_root_file "/sshd-settings" "$settings"
        _apply_fix "3.3.2"
        assert_contains "INPUT rules" "--dports ${ports} -j ACCEPT" "$(< "${TEST_ROOT}/iptables.log")"
        assert_control "3.3.2" "PASS"
    done <<'CASES'
2222|port 2222\nlistenaddress [::]:2222\nlistenaddress 0.0.0.0:2222
22,2222|port 2222\nport 22\nlistenaddress [::]:2222\nlistenaddress 0.0.0.0:2222\nlistenaddress [::]:22\nlistenaddress 0.0.0.0:22
2222|port 22\nlistenaddress 0.0.0.0:2222
443,2022|port 22\nlistenaddress [2001:db8::1]:2022\nlistenaddress 192.0.2.10:443
2022|port 22\nlistenaddress 192.0.2.10:2022 rdomain mgmt
CASES
}

test_input_fix_stops_when_sshd_does_not_name_its_ports() {
    CURRENT_TEST="test_input_fix_stops_when_sshd_does_not_name_its_ports"
    _failing_root "3.3.2"
    rm "${TEST_ROOT}/sshd-settings"
    _apply_fix "3.3.2"
    assert_equals "stopped" "yes" "$( (( FIX_STATUS == 0 )) || echo yes)"
    assert_missing "${TEST_ROOT}/iptables.log"
    assert_control "3.3.2" "FAIL"
}

test_bootloader_fix_protects_the_menu_but_not_the_reboot() {
    CURRENT_TEST="test_bootloader_fix_protects_the_menu_but_not_the_reboot"
    _failing_root "1.4.1"
    _apply_fix "1.4.1"
    assert_contains "10_linux" 'CLASS="--unrestricted --class gnu-linux' "$(< "${TEST_ROOT}/etc/grub.d/10_linux")"
    assert_equals "mode of the file with the hash" "700" "$(stat -c %a "${TEST_ROOT}/etc/grub.d/40_custom")"
}
