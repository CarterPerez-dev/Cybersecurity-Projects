#!/usr/bin/env bash
# ©AngelaMos | 2026
# 05_access.sh
#
# Section 5 checks: Cron and SSH hardening
#
# Implements controls 5.1.1-5.2.14 covering cron daemon and SSH
# server configuration. Verifies cron is enabled and running and checks
# permissions/ownership on /etc/crontab, cron.hourly, and cron.daily
# (root:root, 0600/0700). SSH checks cover sshd_config permissions
# (0600 root-owned), access restrictions (AllowUsers/AllowGroups/
# DenyUsers/DenyGroups), host private key permissions, LogLevel (INFO
# or VERBOSE), X11Forwarding (no), MaxAuthTries (<=4), IgnoreRhosts
# (yes), PermitRootLogin (no), PermitEmptyPasswords (no),
# PermitUserEnvironment (no), weak cipher/MAC/KexAlgorithm rejection
# (CBC ciphers, MD5/SHA1-96 MACs, DH group1/14-sha1 KEX), and
# LoginGraceTime (1-60s, because 0 means no limit).
#
# The SSH checks judge the settings sshd ends up with. On a live system
# sshd -T prints them. In a test root, or when sshd -T refuses to run,
# _parse_sshd_config follows sshd's own rules: the first value of a
# keyword wins, Include files are read in place and in byte order, and
# Match blocks do not count, except "Match all", which overrides the
# global values of the keywords a Match block may set. It cannot know
# the algorithm lists built into sshd, so a Ciphers, MACs, or
# KexAlgorithms value that edits those lists (+, -, ^) is a WARN unless
# it adds a weak entry.
#
# Connects to:
#   lib/constants.sh    - SSHD_CONFIG, SSHD_INCLUDE_DEPTH,
#                         SSHD_GLOBAL_KEYWORDS
#   lib/registry.sh     - record_result for each control
#   lib/utils.sh        - service_is_enabled, service_is_active,
#                         file_exists, unreadable_path, run_cmd,
#                         range_error, mode_exceeds
#   checks/00_shared.sh - _require_readable, _require_service_links,
#                         _check_file_permissions

declare -g SSHD_SETTINGS=""

check_5_1_1() {
    local id="5.1.1"
    local status="$STATUS_PASS"
    local evidence=""

    if ! service_is_enabled "cron"; then
        _require_service_links "$id" || return 0
        status="$STATUS_FAIL"
        evidence="cron daemon is not enabled"
    elif [[ "$SYSROOT" != "/" ]]; then
        evidence="cron daemon is enabled"
    elif service_is_active "cron"; then
        evidence="cron daemon is enabled and running"
    else
        status="$STATUS_FAIL"
        evidence="cron daemon is enabled but not running"
    fi

    record_result "$id" "$status" "$evidence"
}

check_5_1_2() {
    _check_file_permissions "5.1.2" "/etc/crontab" "600" "root" "root"
}

check_5_1_3() {
    _check_file_permissions "5.1.3" "/etc/cron.hourly" "700" "root" "root"
}

check_5_1_4() {
    _check_file_permissions "5.1.4" "/etc/cron.daily" "700" "root" "root"
}

check_5_2_1() {
    _check_file_permissions "5.2.1" "$SSHD_CONFIG" "600" "root" "root"
}

_sshd_seconds() {
    local rest="${1,,}"
    local total=0
    local unit

    while [[ "$rest" =~ ^([0-9]{1,9})([smhdw]?)(.*)$ ]]; do
        case "${BASH_REMATCH[2]}" in
            m) unit=60 ;;
            h) unit=3600 ;;
            d) unit=86400 ;;
            w) unit=604800 ;;
            *) unit=1 ;;
        esac
        total=$((total + 10#${BASH_REMATCH[1]} * unit))
        rest="${BASH_REMATCH[3]}"
    done

    if [[ -z "$rest" ]]; then
        echo "$total"
    else
        echo "$1"
    fi
}

_parse_sshd_config() {
    local file="$1"
    local depth="$2"
    local scope="$3"
    local LC_ALL=C
    local args=()
    local line keyword value pattern path

    if [[ ! -r "$file" ]] || (( depth > SSHD_INCLUDE_DEPTH )); then
        return 1
    fi

    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ "${line//[\"\']/}" =~ ^[[:space:]]*([[:alnum:]]+)[[:space:]]*=?(.*)$ ]] || continue
        keyword="${BASH_REMATCH[1],,}"
        IFS=$' \t\r' read -ra args <<< "${BASH_REMATCH[2]}"
        (( ${#args[@]} > 0 )) || continue

        if [[ "$keyword" == "match" && "${args[0],,}" == "all" ]]; then
            scope="all"
        elif [[ "$keyword" == "match" ]]; then
            scope="conditional"
        elif [[ "$scope" == "conditional" ]]; then
            continue
        elif [[ "$keyword" == "include" ]]; then
            for pattern in "${args[@]}"; do
                [[ "$pattern" != \#* ]] || break
                [[ "$pattern" == /* ]] || pattern="${SSHD_CONFIG%/*}/${pattern}"
                ! unreadable_path "$pattern" > /dev/null || return 1
                # shellcheck disable=SC2231 # the pattern must expand
                for path in "${SYSROOT%/}"$pattern; do
                    [[ -f "$path" ]] || continue
                    _parse_sshd_config "$path" $((depth + 1)) "$scope" || return 1
                done
            done
        else
            value="${args[0]}"
            if [[ "$keyword" == "logingracetime" ]]; then
                value=$(_sshd_seconds "$value")
            fi
            if [[ "$SSHD_GLOBAL_KEYWORDS" == *" ${keyword} "* ]]; then
                echo "global ${keyword} ${value}"
            else
                echo "${scope} ${keyword} ${value}"
            fi
        fi
    done < "$file"
}

_sshd_settings() {
    local settings

    if run_cmd sshd -T; then
        return
    fi

    settings=$(_parse_sshd_config "${SYSROOT}${SSHD_CONFIG}" 0 "global") || return 1
    sort -s -k1,1 <<< "$settings" | cut -d' ' -f2-
}

_load_sshd_settings() {
    local id="$1"

    if ! file_exists "$SSHD_CONFIG"; then
        _require_readable "$id" "$SSHD_CONFIG" || return 1
        record_result "$id" "$STATUS_SKIP" "sshd_config not found"
        return 1
    fi

    if ! SSHD_SETTINGS=$(_sshd_settings); then
        record_result "$id" "$STATUS_SKIP" \
            "sshd_config or a file it includes could not be read (run as root)"
        return 1
    fi
}

_sshd_value() {
    awk -v keyword="${1,,}" '$1 == keyword { print $2; exit }' <<< "$SSHD_SETTINGS"
}

check_5_2_2() {
    local id="5.2.2"
    local status="$STATUS_PASS"
    local evidence=""

    _load_sshd_settings "$id" || return 0

    local directive
    local found_list=""

    for directive in "AllowUsers" "AllowGroups" "DenyUsers" "DenyGroups"; do
        if [[ -n "$(_sshd_value "$directive")" ]]; then
            found_list="${found_list:+${found_list}, }${directive}"
        fi
    done

    if [[ -n "$found_list" ]]; then
        evidence="SSH access limited via: ${found_list}"
    else
        status="$STATUS_FAIL"
        evidence="No SSH access restrictions configured (no AllowUsers/AllowGroups/DenyUsers/DenyGroups)"
    fi

    record_result "$id" "$status" "$evidence"
}

check_5_2_3() {
    local id="5.2.3"
    local status="$STATUS_PASS"
    local evidence=""

    local bad_keys=""
    local key_count=0
    local key_file file_stat perms owner

    _require_readable "$id" "/etc/ssh" || return 0

    for key_file in "${SYSROOT}"/etc/ssh/ssh_host_*_key; do
        [[ -f "$key_file" ]] || continue
        ((key_count++)) || true

        if ! file_stat=$(run_cmd stat -Lc '%a %U' "$key_file"); then
            status="$STATUS_SKIP"
            evidence="SSH host key permissions not checked (requires a live system)"
            record_result "$id" "$status" "$evidence"
            return
        fi

        read -r perms owner <<< "$file_stat"
        if [[ "$owner" != "root" ]] || mode_exceeds "$perms" "600"; then
            bad_keys="${bad_keys:+${bad_keys}, }${key_file##*/}(${perms}/${owner})"
        fi
    done

    if [[ "$key_count" -eq 0 ]]; then
        status="$STATUS_SKIP"
        evidence="No SSH host private keys found"
    elif [[ -n "$bad_keys" ]]; then
        status="$STATUS_FAIL"
        evidence="Insecure SSH private key files: ${bad_keys}"
    else
        evidence="All ${key_count} SSH private key file(s) have correct permissions"
    fi

    record_result "$id" "$status" "$evidence"
}

check_5_2_4() {
    local id="5.2.4"
    local status="$STATUS_PASS"
    local evidence=""

    _load_sshd_settings "$id" || return 0

    local value
    value=$(_sshd_value "LogLevel")

    if [[ -z "$value" ]]; then
        evidence="LogLevel not set (default is INFO)"
    elif [[ "${value^^}" == "INFO" || "${value^^}" == "VERBOSE" ]]; then
        evidence="SSH LogLevel = ${value}"
    else
        status="$STATUS_FAIL"
        evidence="SSH LogLevel = ${value} (expected INFO or VERBOSE)"
    fi

    record_result "$id" "$status" "$evidence"
}

_check_ssh_value() {
    local id="$1"
    local directive="$2"
    local expected="$3"
    local default_status="$4"
    local default_msg="$5"
    local pass_msg="$6"

    local status="$STATUS_PASS"
    local evidence=""

    _load_sshd_settings "$id" || return 0

    local value
    value=$(_sshd_value "$directive")

    if [[ -z "$value" ]]; then
        status="$default_status"
        evidence="${directive} not set (${default_msg})"
    elif [[ "${value,,}" == "${expected,,}" ]]; then
        evidence="$pass_msg"
    else
        status="$STATUS_FAIL"
        evidence="${directive} = ${value} (expected ${expected})"
    fi

    record_result "$id" "$status" "$evidence"
}

check_5_2_5() {
    _check_ssh_value "5.2.5" "X11Forwarding" "no" "$STATUS_PASS" \
        "default is no" "SSH X11Forwarding is disabled"
}

_check_ssh_range() {
    local id="$1"
    local directive="$2"
    local min="$3"
    local max="$4"
    local default_msg="$5"

    local status="$STATUS_PASS"
    local evidence=""

    _load_sshd_settings "$id" || return 0

    local value problem
    value=$(_sshd_value "$directive")
    problem=$(range_error "$value" "$min" "$max")

    if [[ -z "$value" ]]; then
        status="$STATUS_FAIL"
        evidence="${directive} not set (${default_msg})"
    elif [[ -n "$problem" ]]; then
        status="$STATUS_FAIL"
        evidence="${directive} = ${value} (${problem})"
    else
        evidence="SSH ${directive} = ${value}"
    fi

    record_result "$id" "$status" "$evidence"
}

check_5_2_6() { _check_ssh_range "5.2.6" "MaxAuthTries" 0 4 "default is 6"; }

check_5_2_7() {
    _check_ssh_value "5.2.7" "IgnoreRhosts" "yes" "$STATUS_PASS" \
        "default is yes" "SSH IgnoreRhosts = yes"
}

check_5_2_8() {
    _check_ssh_value "5.2.8" "PermitRootLogin" "no" "$STATUS_FAIL" \
        "default allows root login" "SSH root login is disabled (PermitRootLogin = no)"
}

check_5_2_9() {
    _check_ssh_value "5.2.9" "PermitEmptyPasswords" "no" "$STATUS_PASS" \
        "default is no" "SSH empty passwords are disabled"
}

check_5_2_10() {
    _check_ssh_value "5.2.10" "PermitUserEnvironment" "no" "$STATUS_PASS" \
        "default is no" "SSH user environment processing is disabled"
}

_check_ssh_no_weak() {
    local id="$1"
    local directive="$2"
    local label="$3"
    shift 3
    local weak_items=("$@")

    local status="$STATUS_PASS"
    local evidence=""

    _load_sshd_settings "$id" || return 0

    local value weak
    local found_weak=""
    value=$(_sshd_value "$directive")

    for weak in "${weak_items[@]}"; do
        if [[ ",${value#[+^]}," == *",${weak},"* && "$value" != -* ]]; then
            found_weak="${found_weak:+${found_weak}, }${weak}"
        fi
    done

    if [[ -z "$value" ]]; then
        status="$STATUS_WARN"
        evidence="${directive} not explicitly configured (using defaults)"
    elif [[ -n "$found_weak" ]]; then
        status="$STATUS_FAIL"
        evidence="Weak SSH ${label} found: ${found_weak}"
    elif [[ "$value" == [-+^]* ]]; then
        status="$STATUS_WARN"
        evidence="${directive} = ${value} edits the list built into sshd (check with sshd -T)"
    else
        evidence="Only strong SSH ${label} configured"
    fi

    record_result "$id" "$status" "$evidence"
}

check_5_2_11() {
    _check_ssh_no_weak "5.2.11" "Ciphers" "ciphers" \
        "3des-cbc" "aes128-cbc" "aes192-cbc" "aes256-cbc" \
        "blowfish-cbc" "cast128-cbc" "arcfour" "arcfour128" "arcfour256"
}

check_5_2_12() {
    _check_ssh_no_weak "5.2.12" "MACs" "MACs" \
        "hmac-md5" "hmac-md5-96" "hmac-md5-etm@openssh.com" \
        "hmac-md5-96-etm@openssh.com" "hmac-sha1-96" \
        "hmac-sha1-96-etm@openssh.com" "umac-64@openssh.com" \
        "umac-64-etm@openssh.com"
}

check_5_2_13() {
    _check_ssh_no_weak "5.2.13" "KexAlgorithms" "key exchange algorithms" \
        "diffie-hellman-group1-sha1" "diffie-hellman-group14-sha1" \
        "diffie-hellman-group-exchange-sha1"
}

check_5_2_14() { _check_ssh_range "5.2.14" "LoginGraceTime" 1 60 "default is 120"; }
