#!/usr/bin/env bash
# ©AngelaMos | 2026
# 00_shared.sh
#
# Check helpers used by more than one section
#
# _require_readable records SKIP and returns 1 when the current user may
# not read one of the given files, or may not enter the directory it
# would be in. Checks call it before they conclude anything from a file
# or text that is not there. _require_service_links does the same for
# the links that show which services are enabled in a test root. On a
# live system it asks for nothing, because systemctl answers every user.
#
# _check_module_disabled (1.1.x filesystems, 3.4.x protocols) fails a
# kernel module that is loaded, whatever modprobe.d says about it, and
# otherwise looks for a directive that disables it. In modprobe.d,
# directives count only as whole lines, so a comment or a longer module
# name does not. Without one, modprobe -n -v decides on a live system.
# _check_file_permissions (1.4.2, 5.1.2-5.1.4, 5.2.1, 6.1.x) compares
# owner, group, and mode of a file or directory. It skips in test mode:
# a copied tree carries the owner and modes of whoever made the copy.
#
# Connects to:
#   lib/constants.sh - ENABLED_SERVICES_DIR
#   lib/registry.sh  - record_result for each control
#   lib/utils.sh     - unreadable_path, run_cmd, mode_exceeds

_require_readable() {
    local id="$1"
    local path
    shift

    path=$(unreadable_path "$@") || return 0
    record_result "$id" "$STATUS_SKIP" "${path} is not readable (run as root)"
    return 1
}

_require_service_links() {
    [[ "$SYSROOT" == "/" ]] || _require_readable "$1" "$ENABLED_SERVICES_DIR"
}

_modprobe_config_disabling() {
    local module="$1"
    local directive="^\s*(install\s+${module}\s+(/usr)?/bin/(true|false)|blacklist\s+${module})\s*(#.*)?$"
    local conf plan

    for conf in "${SYSROOT}"/etc/modprobe.d/*.conf; do
        if [[ -f "$conf" ]] && grep -qsE "$directive" "$conf"; then
            echo "/etc/modprobe.d/${conf##*/}"
            return 0
        fi
    done

    plan=$(run_cmd modprobe -n -v "$module") || return 1
    grep -qE '^install (/usr)?/bin/(true|false)' <<< "$plan" || return 1
    echo "modprobe config"
}

_check_module_disabled() {
    local id="$1"
    local module="$2"

    local status="$STATUS_PASS"
    local evidence=""
    local config

    if grep -qs "^${module} " "${SYSROOT}/proc/modules"; then
        status="$STATUS_FAIL"
        evidence="${module} module is currently loaded"
    elif config=$(_modprobe_config_disabling "$module"); then
        evidence="${module} disabled via ${config}"
    else
        _require_readable "$id" "/etc/modprobe.d/*.conf" || return 0
        status="$STATUS_FAIL"
        evidence="No modprobe config found disabling ${module}"
    fi

    record_result "$id" "$status" "$evidence"
}

_check_file_permissions() {
    local id="$1"
    local filepath="$2"
    local expected_perms="$3"
    local expected_owner="$4"
    local expected_group="$5"

    local status="$STATUS_PASS"
    local evidence=""
    local full_path="${SYSROOT}${filepath}"

    if [[ ! -e "$full_path" ]]; then
        _require_readable "$id" "$filepath" || return 0
        status="$STATUS_SKIP"
        evidence="${filepath} not found"
        record_result "$id" "$status" "$evidence"
        return
    fi

    local file_stat
    if file_stat=$(run_cmd stat -Lc '%a %U %G' "$full_path"); then
        local perms owner group
        read -r perms owner group <<< "$file_stat"

        local issues=""

        if [[ "$owner" != "$expected_owner" ]]; then
            issues="${issues:+${issues}; }owner is ${owner} (expected ${expected_owner})"
        fi
        if [[ "$group" != "$expected_group" ]]; then
            issues="${issues:+${issues}; }group is ${group} (expected ${expected_group})"
        fi
        if mode_exceeds "$perms" "$expected_perms"; then
            issues="${issues:+${issues}; }permissions ${perms} (expected ${expected_perms} or stricter)"
        fi

        if [[ -n "$issues" ]]; then
            status="$STATUS_FAIL"
            evidence="${filepath}: ${issues}"
        else
            evidence="${filepath} permissions ${perms}, owned by ${owner}:${group}"
        fi
    else
        status="$STATUS_SKIP"
        evidence="${filepath} permissions not checked (requires a live system)"
    fi

    record_result "$id" "$status" "$evidence"
}
