#!/usr/bin/env bash
# ©AngelaMos | 2026
# 01_initial_setup.sh
#
# Section 1 checks: Initial Setup
#
# Implements controls 1.1.1-1.5.3 covering filesystem hardening and
# kernel protections. Checks kernel module disabling for eight legacy
# filesystems (cramfs, freevxfs, jffs2, hfs, hfsplus, squashfs, udf,
# vfat). Verifies /tmp as a separate partition with noexec, nosuid, and
# nodev mount options, from the kernel's mount table when there is one
# and from fstab otherwise. Validates package repository configuration,
# GPG key presence, GRUB bootloader password (a superuser and a password
# in the configuration GRUB loads), grub.cfg permissions and ownership,
# single-user mode authentication (sulogin in the start command that
# rescue.service and emergency.service end up with), ASLR
# (kernel.randomize_va_space=2), core dump restrictions (limits.conf
# + fs.suid_dumpable), and prelink removal.
#
# Connects to:
#   lib/registry.sh          - record_result for each control
#   lib/utils.sh             - get_sysctl, read_file, run_cmd,
#                               file_exists, package_is_installed
#   checks/00_shared.sh      - _require_readable, _check_module_disabled,
#                               _check_file_permissions
#   controls/registry_data.sh - defines control IDs 1.x.x

check_1_1_1() { _check_module_disabled "1.1.1" "cramfs"; }
check_1_1_2() { _check_module_disabled "1.1.2" "freevxfs"; }
check_1_1_3() { _check_module_disabled "1.1.3" "jffs2"; }
check_1_1_4() { _check_module_disabled "1.1.4" "hfs"; }
check_1_1_5() { _check_module_disabled "1.1.5" "hfsplus"; }
check_1_1_6() { _check_module_disabled "1.1.6" "squashfs"; }
check_1_1_7() { _check_module_disabled "1.1.7" "udf"; }
check_1_1_8() { _check_module_disabled "1.1.8" "vfat"; }

_tmp_options_in() {
    awk '
        $1 !~ /^#/ && $2 == "/tmp" { options = $4 ? $4 : "defaults" }
        END { print options }' <<< "$(read_file "$1")"
}

_mount_table() {
    if file_exists "/proc/mounts"; then
        echo "/proc/mounts"
    else
        echo "/etc/fstab"
    fi
}

check_1_2_1() {
    local id="1.2.1"
    local status="$STATUS_PASS"
    local evidence=""

    _require_readable "$id" "$(_mount_table)" || return 0

    if [[ -n "$(_tmp_options_in "$(_mount_table)")" ]]; then
        evidence="/tmp is a separate partition"
    elif [[ -n "$(_tmp_options_in "/etc/fstab")" ]]; then
        status="$STATUS_FAIL"
        evidence="/tmp is listed in fstab but not mounted"
    else
        status="$STATUS_FAIL"
        evidence="/tmp is not configured as a separate partition"
    fi

    record_result "$id" "$status" "$evidence"
}

_check_tmp_mount_option() {
    local id="$1"
    local option="$2"

    local status="$STATUS_PASS"
    local evidence=""

    _require_readable "$id" "$(_mount_table)" || return 0

    local options
    options=$(_tmp_options_in "$(_mount_table)")

    if [[ -z "$options" ]]; then
        status="$STATUS_SKIP"
        evidence="/tmp partition not found or not accessible"
    elif [[ ",${options}," == *",${option},"* ]]; then
        evidence="${option} is set on /tmp (${options})"
    else
        status="$STATUS_FAIL"
        evidence="${option} is not set on /tmp (${options})"
    fi

    record_result "$id" "$status" "$evidence"
}

check_1_2_2() { _check_tmp_mount_option "1.2.2" "noexec"; }
check_1_2_3() { _check_tmp_mount_option "1.2.3" "nosuid"; }
check_1_2_4() { _check_tmp_mount_option "1.2.4" "nodev"; }

check_1_3_1() {
    local id="1.3.1"
    local status="$STATUS_PASS"
    local evidence=""

    local apt_dir="${SYSROOT}/etc/apt"
    local entries files
    entries=$(grep -scE '^\s*deb\s' "${apt_dir}/sources.list") || true
    files=$(grep -slE '^\s*(deb\s|URIs:)' "$apt_dir"/sources.list.d/*.{list,sources} | wc -l) || true

    if (( entries > 0 )); then
        evidence="Found ${entries} repo(s) in sources.list"
    fi
    if (( files > 0 )); then
        evidence="${evidence:+${evidence}; }${files} source file(s) in sources.list.d"
    fi

    if [[ -z "$evidence" ]]; then
        _require_readable "$id" "/etc/apt/sources.list" "/etc/apt/sources.list.d/*" || return 0
        status="$STATUS_FAIL"
        evidence="No package repositories configured"
    fi

    record_result "$id" "$status" "$evidence"
}

check_1_3_2() {
    local id="1.3.2"
    local status="$STATUS_PASS"
    local evidence=""

    local trusted_dir="${SYSROOT}/etc/apt/trusted.gpg.d"
    local keyrings_dir="${SYSROOT}/etc/apt/keyrings"
    local found_keys="false"

    if [[ -d "$trusted_dir" ]]; then
        local key_files
        key_files=$(find "$trusted_dir" -maxdepth 1 -name "*.gpg" -o -name "*.asc" 2>/dev/null | head -20) || true
        if [[ -n "$key_files" ]]; then
            local key_count
            key_count=$(echo "$key_files" | wc -l)
            found_keys="true"
            evidence="${key_count} GPG key(s) in trusted.gpg.d"
        fi
    fi

    if [[ -d "$keyrings_dir" ]]; then
        local keyring_files
        keyring_files=$(find "$keyrings_dir" -maxdepth 1 -name "*.gpg" -o -name "*.asc" 2>/dev/null | head -20) || true
        if [[ -n "$keyring_files" ]]; then
            local ring_count
            ring_count=$(echo "$keyring_files" | wc -l)
            found_keys="true"
            if [[ -n "$evidence" ]]; then
                evidence="${evidence}; ${ring_count} keyring(s) in apt/keyrings"
            else
                evidence="${ring_count} keyring(s) in apt/keyrings"
            fi
        fi
    fi

    if [[ "$found_keys" == "false" ]]; then
        local apt_key_output
        if apt_key_output=$(run_cmd apt-key list 2>/dev/null) && [[ -n "$apt_key_output" ]]; then
            found_keys="true"
            evidence="GPG keys found via apt-key"
        fi
    fi

    if [[ "$found_keys" == "false" ]]; then
        _require_readable "$id" "/etc/apt/trusted.gpg.d" "/etc/apt/keyrings" || return 0
        status="$STATUS_FAIL"
        evidence="No GPG keys configured for package verification"
    fi

    record_result "$id" "$status" "$evidence"
}

check_1_4_1() {
    local id="1.4.1"
    local status="$STATUS_PASS"
    local evidence=""

    local location="/boot/grub/grub.cfg"
    local config=""
    local script

    _require_readable "$id" "$location" || return 0

    if file_exists "$location"; then
        config=$(read_file "$location")
    else
        location="/etc/grub.d"
        _require_readable "$id" "${location}/*" || return 0
        for script in "${SYSROOT}${location}"/*; do
            [[ -f "$script" ]] || continue
            config+="$(< "$script")"$'\n'
        done
    fi

    if grep -qE '^\s*(set\s+)?superusers=' <<< "$config" \
        && grep -qE '^\s*password(_pbkdf2)?\s+\S+\s+\S' <<< "$config"; then
        evidence="Bootloader password set in ${location}"
    else
        status="$STATUS_FAIL"
        evidence="Bootloader password is not set"
    fi

    record_result "$id" "$status" "$evidence"
}

check_1_4_2() {
    _check_file_permissions "1.4.2" "/boot/grub/grub.cfg" "600" "root" "root"
}

_unit_start_commands() {
    local unit="$1"
    local prefix path name
    local files=()
    local -A drop_ins=()

    for prefix in "/usr/lib" "/run" "/etc"; do
        path="${SYSROOT}${prefix}/systemd/system/${unit}"
        [[ -f "$path" ]] && files=("$path")
        for path in "${path}.d"/*.conf; do
            [[ -f "$path" ]] && drop_ins["${path##*/}"]="$path"
        done
    done

    (( ${#files[@]} > 0 )) || return 1

    if (( ${#drop_ins[@]} > 0 )); then
        while IFS= read -r name; do
            files+=("${drop_ins[$name]}")
        done < <(printf '%s\n' "${!drop_ins[@]}" | LC_ALL=C sort)
    fi

    awk '
        /^[[:space:]]*ExecStart[[:space:]]*=/ {
            sub(/^[^=]*=[[:space:]]*/, "")
            commands = $0 == "" ? "" : commands $0 "\n"
        }
        END { printf "%s", commands }' "${files[@]}"
}

check_1_4_3() {
    local id="1.4.3"
    local status="$STATUS_PASS"
    local evidence=""

    local unit commands
    local authenticated=""
    local open=""

    for unit in rescue.service emergency.service; do
        _require_readable "$id" {/usr/lib,/run,/etc}/systemd/system/"$unit"{,".d/*.conf"} || return 0
        commands=$(_unit_start_commands "$unit") || continue
        if [[ "$commands" == *sulogin* ]]; then
            authenticated="${authenticated:+${authenticated}, }${unit}"
        else
            open="${open:+${open}, }${unit}"
        fi
    done

    if [[ -n "$open" ]]; then
        status="$STATUS_FAIL"
        evidence="Authentication not required for single-user mode: ${open}"
    elif [[ -n "$authenticated" ]]; then
        evidence="sulogin required by ${authenticated}"
    elif grep -qsE '^[^#]*sulogin' "${SYSROOT}/etc/inittab"; then
        evidence="sulogin required via /etc/inittab"
    else
        status="$STATUS_FAIL"
        evidence="Authentication not required for single-user mode"
    fi

    record_result "$id" "$status" "$evidence"
}

check_1_5_1() {
    local id="1.5.1"
    local status="$STATUS_PASS"
    local evidence=""

    local aslr_value
    aslr_value=$(get_sysctl "kernel.randomize_va_space") || true

    if [[ -z "$aslr_value" ]]; then
        status="$STATUS_SKIP"
        evidence="Unable to determine ASLR status"
    elif [[ "$aslr_value" == "2" ]]; then
        evidence="ASLR is fully enabled (kernel.randomize_va_space = 2)"
    elif [[ "$aslr_value" == "1" ]]; then
        status="$STATUS_WARN"
        evidence="ASLR is partially enabled (kernel.randomize_va_space = 1, expected 2)"
    else
        status="$STATUS_FAIL"
        evidence="ASLR is disabled (kernel.randomize_va_space = ${aslr_value}, expected 2)"
    fi

    record_result "$id" "$status" "$evidence"
}

check_1_5_2() {
    local id="1.5.2"
    local status="$STATUS_PASS"
    local evidence=""

    local limits_ok="false"
    local sysctl_ok="false"
    local limits_file="${SYSROOT}/etc/security/limits.conf"
    local limits_dir="${SYSROOT}/etc/security/limits.d"

    if [[ -f "$limits_file" ]]; then
        if grep -qE '^\s*\*\s+hard\s+core\s+0\s*(#.*)?$' "$limits_file" 2>/dev/null; then
            limits_ok="true"
        fi
    fi

    if [[ "$limits_ok" == "false" && -d "$limits_dir" ]]; then
        for lconf in "${limits_dir}"/*.conf; do
            [[ -f "$lconf" ]] || continue
            if grep -qE '^\s*\*\s+hard\s+core\s+0\s*(#.*)?$' "$lconf" 2>/dev/null; then
                limits_ok="true"
                break
            fi
        done
    fi

    local dumpable
    dumpable=$(get_sysctl "fs.suid_dumpable") || true

    if [[ "$dumpable" == "0" ]]; then
        sysctl_ok="true"
    fi

    if [[ "$limits_ok" == "false" && "$sysctl_ok" == "true" ]]; then
        _require_readable "$id" "/etc/security/limits.conf" "/etc/security/limits.d/*.conf" || return 0
    fi

    if [[ "$limits_ok" == "true" && "$sysctl_ok" == "true" ]]; then
        evidence="Core dumps restricted (limits.conf + fs.suid_dumpable = 0)"
    elif [[ "$limits_ok" == "true" && "$sysctl_ok" == "false" ]]; then
        status="$STATUS_FAIL"
        evidence="Core limit set but fs.suid_dumpable = ${dumpable:-unknown} (expected 0)"
    elif [[ "$limits_ok" == "false" && "$sysctl_ok" == "true" ]]; then
        status="$STATUS_FAIL"
        evidence="fs.suid_dumpable = 0 but hard core 0 not set in limits.conf"
    else
        status="$STATUS_FAIL"
        evidence="Core dumps not restricted (missing limits.conf and sysctl settings)"
    fi

    record_result "$id" "$status" "$evidence"
}

check_1_5_3() {
    local id="1.5.3"
    local status="$STATUS_PASS"
    local evidence=""

    if package_is_installed "prelink"; then
        status="$STATUS_FAIL"
        evidence="prelink is installed"
    elif file_exists "/usr/sbin/prelink"; then
        status="$STATUS_FAIL"
        evidence="prelink binary found at /usr/sbin/prelink"
    else
        _require_readable "$id" "/usr/sbin/prelink" || return 0
        evidence="prelink is not installed"
    fi

    record_result "$id" "$status" "$evidence"
}
