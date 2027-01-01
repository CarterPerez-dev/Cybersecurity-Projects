#!/usr/bin/env bash
# ©AngelaMos | 2026
# 06_maintenance.sh
#
# Section 6 checks: System Maintenance
#
# Implements controls 6.1.1-6.2.5 for critical file integrity and
# account hygiene. Verifies permissions and ownership on five sensitive
# files (/etc/passwd 644 root:root, /etc/shadow 640 root:shadow,
# /etc/group 644 root:root, /etc/gshadow 640 root:shadow, /etc/passwd-
# 644 root:root) via the _check_file_permissions helper. Detects
# duplicate UIDs, duplicate GIDs, and duplicate usernames in
# /etc/passwd and /etc/group using awk/sort/uniq. Enforces that only
# root has UID 0 and detects legacy NIS entries that begin with '+:' in
# passwd, shadow, and group files. A lone '+', '+name', and '+@netgroup'
# are NIS entries too, but 6.2.5 does not find them.
#
# Connects to:
#   lib/registry.sh     - record_result for each control
#   lib/utils.sh        - file_exists, join_list
#   checks/00_shared.sh - _require_readable, _check_file_permissions

check_6_1_1() {
    _check_file_permissions "6.1.1" "/etc/passwd" "644" "root" "root"
}

check_6_1_2() {
    _check_file_permissions "6.1.2" "/etc/shadow" "640" "root" "shadow"
}

check_6_1_3() {
    _check_file_permissions "6.1.3" "/etc/group" "644" "root" "root"
}

check_6_1_4() {
    _check_file_permissions "6.1.4" "/etc/gshadow" "640" "root" "shadow"
}

check_6_1_5() {
    _check_file_permissions "6.1.5" "/etc/passwd-" "644" "root" "root"
}

_check_duplicates() {
    local id="$1"
    local file="$2"
    local field="$3"
    local label="$4"

    local status="$STATUS_PASS"
    local evidence="No duplicate ${label} found"
    local duplicates=()

    _require_readable "$id" "$file" || return 0

    if ! file_exists "$file"; then
        status="$STATUS_SKIP"
        evidence="${file} not found"
        record_result "$id" "$status" "$evidence"
        return
    fi

    mapfile -t duplicates < <(awk -F: -v field="$field" \
        '$field != "" { print $field }' "${SYSROOT}${file}" | sort | uniq -d)

    if (( ${#duplicates[@]} > 0 )); then
        status="$STATUS_FAIL"
        evidence="Duplicate ${label} found: $(join_list "${duplicates[@]}")"
    fi

    record_result "$id" "$status" "$evidence"
}

check_6_2_1() { _check_duplicates "6.2.1" "/etc/passwd" 3 "UIDs"; }
check_6_2_2() { _check_duplicates "6.2.2" "/etc/group" 3 "GIDs"; }
check_6_2_3() { _check_duplicates "6.2.3" "/etc/passwd" 1 "user names"; }

check_6_2_4() {
    local id="6.2.4"
    local status="$STATUS_PASS"
    local evidence=""

    _require_readable "$id" "/etc/passwd" || return 0

    if ! file_exists "/etc/passwd"; then
        status="$STATUS_SKIP"
        evidence="/etc/passwd not found"
        record_result "$id" "$status" "$evidence"
        return
    fi

    local others=()
    mapfile -t others < <(awk -F: \
        'NF > 2 && $3 == 0 && $1 != "root" { print $1 }' "${SYSROOT}/etc/passwd")

    if (( ${#others[@]} > 0 )); then
        status="$STATUS_FAIL"
        evidence="Non-root accounts with UID 0: $(join_list "${others[@]}")"
    elif grep -qE '^root:[^:]*:0+:' "${SYSROOT}/etc/passwd"; then
        evidence="Only root has UID 0"
    else
        status="$STATUS_WARN"
        evidence="No accounts with UID 0 found"
    fi

    record_result "$id" "$status" "$evidence"
}

check_6_2_5() {
    local id="6.2.5"
    local status="$STATUS_PASS"
    local evidence=""

    local files_to_check=("/etc/passwd" "/etc/shadow" "/etc/group")
    local legacy_found=""
    local filepath

    for filepath in "${files_to_check[@]}"; do
        if grep -qs '^+:' "${SYSROOT}${filepath}"; then
            legacy_found="${legacy_found:+${legacy_found}, }${filepath}"
        fi
    done

    if [[ -n "$legacy_found" ]]; then
        status="$STATUS_FAIL"
        evidence="Legacy + entries found in: ${legacy_found}"
    else
        _require_readable "$id" "${files_to_check[@]}" || return 0
        evidence="No legacy + entries found in passwd/shadow/group"
    fi

    record_result "$id" "$status" "$evidence"
}
