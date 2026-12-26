#!/usr/bin/env bash
# ©AngelaMos | 2026
# 04_logging.sh
#
# Section 4 checks: Logging and Auditing
#
# Implements controls 4.1.1-4.2.4 for the audit subsystem and syslog
# configuration. Verifies auditd is installed, enabled, and configured
# for boot-time auditing (audit=1 in GRUB_CMDLINE_LINUX) with a
# sufficient backlog limit (>=8192). Validates ten categories of audit
# rules in /etc/audit/rules.d/ and audit.rules: time changes
# (adjtimex, settimeofday, clock_settime), user/group modifications,
# network environment changes (sethostname, /etc/issue, /etc/hosts),
# MAC policy changes (SELinux/AppArmor paths), login/logout events,
# session initiation (utmp/wtmp/btmp), DAC permission changes (chmod,
# chown family), unauthorized access attempts (EACCES/EPERM), file
# system mounts, and file deletions (unlink/rename). A rule counts for
# the syscalls, paths, and exit codes it audits, not for text in a
# comment or a key name. Checks rsyslog installation, service status,
# FileCreateMode, and logging rules. rsyslog reads its configuration
# from top to bottom, and $FileCreateMode applies to the rules and
# included files below it, so 4.2.3 checks the mode of each of them.
#
# GRUB runs /etc/default/grub as a shell script. For 4.1.3 and 4.1.4 the
# last GRUB_CMDLINE_LINUX line counts, and with $GRUB_CMDLINE_LINUX in
# it also what the lines above it have set.
#
# Connects to:
#   lib/constants.sh    - RSYSLOG_DEFAULT_FILE_MODE
#   lib/registry.sh     - record_result for each control
#   lib/utils.sh        - package_is_installed, file_exists,
#                         service_is_enabled, range_error, mode_exceeds
#   checks/00_shared.sh - _require_readable, _require_service_links

check_4_1_1() {
    local id="4.1.1"
    local status="$STATUS_PASS"
    local evidence=""

    if package_is_installed "auditd"; then
        evidence="auditd package is installed"
    elif file_exists "/usr/sbin/auditd"; then
        evidence="auditd binary found at /usr/sbin/auditd"
    else
        _require_readable "$id" "/usr/sbin/auditd" || return 0
        status="$STATUS_FAIL"
        evidence="auditd is not installed"
    fi

    record_result "$id" "$status" "$evidence"
}

check_4_1_2() {
    local id="4.1.2"
    local status="$STATUS_PASS"
    local evidence=""

    if service_is_enabled "auditd"; then
        evidence="auditd service is enabled"
    else
        _require_service_links "$id" || return 0
        status="$STATUS_FAIL"
        evidence="auditd service is not enabled"
    fi

    record_result "$id" "$status" "$evidence"
}

_grub_kernel_parameters() {
    awk '
        /^[[:space:]]*GRUB_CMDLINE_LINUX=/ {
            sub(/^[^=]*=/, "")
            count = split($0, words, /["\047[:space:]]+/)
            inherited = parameters
            parameters = ""
            for (i = 1; i <= count; i++) {
                if (words[i] ~ /^\$\{?GRUB_CMDLINE_LINUX\}?$/) {
                    parameters = parameters inherited
                } else {
                    parameters = parameters words[i] "\n"
                }
            }
        }
        END { printf "%s", parameters }' "${SYSROOT}/etc/default/grub"
}

check_4_1_3() {
    local id="4.1.3"
    local status="$STATUS_PASS"
    local evidence=""

    _require_readable "$id" "/etc/default/grub" || return 0

    if ! file_exists "/etc/default/grub"; then
        status="$STATUS_SKIP"
        evidence="/etc/default/grub not found"
        record_result "$id" "$status" "$evidence"
        return
    fi

    local parameters
    parameters=$(_grub_kernel_parameters) || true

    if [[ "$(sed -n 's/^audit=//p' <<< "$parameters" | tail -1)" == "1" ]]; then
        evidence="Pre-auditd auditing enabled (audit=1 in GRUB_CMDLINE_LINUX)"
    else
        status="$STATUS_FAIL"
        evidence="audit=1 not found in GRUB_CMDLINE_LINUX"
    fi

    record_result "$id" "$status" "$evidence"
}

check_4_1_4() {
    local id="4.1.4"
    local status="$STATUS_PASS"
    local evidence=""

    _require_readable "$id" "/etc/default/grub" || return 0

    if ! file_exists "/etc/default/grub"; then
        status="$STATUS_SKIP"
        evidence="/etc/default/grub not found"
        record_result "$id" "$status" "$evidence"
        return
    fi

    local parameters limit problem
    parameters=$(_grub_kernel_parameters) || true
    limit=$(sed -n 's/^audit_backlog_limit=//p' <<< "$parameters" | tail -1)
    problem=$(range_error "$limit" 8192)

    if [[ -z "$limit" ]]; then
        status="$STATUS_FAIL"
        evidence="audit_backlog_limit not found in GRUB_CMDLINE_LINUX"
    elif [[ -n "$problem" ]]; then
        status="$STATUS_FAIL"
        evidence="Audit backlog limit is ${limit} (${problem})"
    else
        evidence="Audit backlog limit is sufficient (${limit})"
    fi

    record_result "$id" "$status" "$evidence"
}

_audited_targets() {
    local files=()
    local file

    for file in "${SYSROOT}"/etc/audit/rules.d/*.rules "${SYSROOT}/etc/audit/audit.rules"; do
        [[ -f "$file" && -r "$file" ]] && files+=("$file")
    done
    (( ${#files[@]} > 0 )) || return 0

    awk '
        function audited(target) {
            sub(/\/$/, "", target)
            print target
        }

        $1 == "-w" { audited($2) }

        $1 ~ /^-[aA]$/ && $2 ~ /^(always,exit|exit,always)$/ {
            for (i = 3; i < NF; i++) {
                value = $(i + 1)
                if ($i == "-S") {
                    count = split(value, syscalls, ",")
                    for (j = 1; j <= count; j++) audited(syscalls[j])
                } else if ($i == "-F" && sub(/^(path=|dir=|exit=-)/, "", value)) {
                    audited(value)
                }
            }
        }' "${files[@]}"
}

_check_audit_rules() {
    local id="$1"
    local description="$2"
    shift 2

    local status="$STATUS_PASS"
    local evidence=""
    local missing=()
    local targets target
    targets=$(_audited_targets)

    for target in "$@"; do
        grep -qxF "${target%/}" <<< "$targets" || missing+=("$target")
    done

    if [[ ${#missing[@]} -gt 0 ]]; then
        _require_readable "$id" "/etc/audit/rules.d/*.rules" "/etc/audit/audit.rules" || return 0
        status="$STATUS_FAIL"
        evidence="Missing audit rules for: ${missing[*]}"
    else
        evidence="${description} audit rules are configured"
    fi

    record_result "$id" "$status" "$evidence"
}

check_4_1_5() {
    _check_audit_rules "4.1.5" "Time change" \
        "adjtimex" "settimeofday" "clock_settime" "/etc/localtime"
}

check_4_1_6() {
    _check_audit_rules "4.1.6" "User/group change" \
        "/etc/group" "/etc/passwd" "/etc/gshadow" "/etc/shadow" "/etc/security/opasswd"
}

check_4_1_7() {
    _check_audit_rules "4.1.7" "Network environment" \
        "sethostname" "setdomainname" "/etc/issue" "/etc/hosts" "/etc/networks"
}

check_4_1_8() {
    local policy_dir="/etc/apparmor/"
    if grep -qx "/etc/selinux" <<< "$(_audited_targets)"; then
        policy_dir="/etc/selinux/"
    fi
    _check_audit_rules "4.1.8" "MAC policy change" "$policy_dir"
}

check_4_1_9() {
    _check_audit_rules "4.1.9" "Login/logout event" \
        "/var/log/lastlog" "/var/run/faillock/"
}

check_4_1_10() {
    _check_audit_rules "4.1.10" "Session initiation" \
        "/var/run/utmp" "/var/log/wtmp" "/var/log/btmp"
}

check_4_1_11() {
    _check_audit_rules "4.1.11" "DAC permission change" \
        "chmod" "chown" "fchmod" "fchown" "lchown" "setxattr"
}

check_4_1_12() {
    _check_audit_rules "4.1.12" "Unauthorized file access" \
        "EACCES" "EPERM"
}

check_4_1_13() {
    _check_audit_rules "4.1.13" "File system mount" \
        "mount"
}

check_4_1_14() {
    _check_audit_rules "4.1.14" "File deletion" \
        "unlink" "rename"
}

check_4_2_1() {
    local id="4.2.1"
    local status="$STATUS_PASS"
    local evidence=""

    if package_is_installed "rsyslog"; then
        evidence="rsyslog package is installed"
    elif file_exists "/usr/sbin/rsyslogd"; then
        evidence="rsyslogd binary found at /usr/sbin/rsyslogd"
    else
        _require_readable "$id" "/usr/sbin/rsyslogd" || return 0
        status="$STATUS_FAIL"
        evidence="rsyslog is not installed"
    fi

    record_result "$id" "$status" "$evidence"
}

check_4_2_2() {
    local id="4.2.2"
    local status="$STATUS_PASS"
    local evidence=""

    if service_is_enabled "rsyslog"; then
        evidence="rsyslog service is enabled"
    else
        _require_service_links "$id" || return 0
        status="$STATUS_FAIL"
        evidence="rsyslog service is not enabled"
    fi

    record_result "$id" "$status" "$evidence"
}

_rsyslog_entries() {
    awk '
        BEGIN { mode = "unset" }
        tolower($1) == "$filecreatemode" { mode = $2 }
        tolower($1) == "$includeconfig" || $1 ~ /^include\(/ { print "include", mode }
        $1 !~ /^[#$]/ && NF > 1 && $NF ~ /^-?\// { print "file", mode }
        $1 !~ /^[#$]/ && NF > 1 && $NF ~ /^@/ { print "remote", mode }
        END { print "end", mode }
    ' "${SYSROOT}/etc/rsyslog.conf"
}

check_4_2_3() {
    local id="4.2.3"
    local status="$STATUS_PASS"
    local evidence=""

    _require_readable "$id" "/etc/rsyslog.conf" || return 0

    if ! file_exists "/etc/rsyslog.conf"; then
        status="$STATUS_SKIP"
        evidence="/etc/rsyslog.conf not found"
        record_result "$id" "$status" "$evidence"
        return
    fi

    local entries entry file_mode
    entries=$(_rsyslog_entries)

    while [[ "$status" == "$STATUS_PASS" ]] && read -r entry file_mode; do
        if [[ "$entry" == "remote" ]]; then
            continue
        elif [[ "$file_mode" == "unset" ]]; then
            status="$STATUS_FAIL"
            evidence="\$FileCreateMode is set below the first logging rule (rsyslog creates its files with ${RSYSLOG_DEFAULT_FILE_MODE})"
        elif [[ ! "$file_mode" =~ ^0[0-7]{3}$ ]]; then
            status="$STATUS_FAIL"
            evidence="rsyslog FileCreateMode is ${file_mode} (rsyslog only accepts 0 and three octal digits)"
        elif mode_exceeds "$file_mode" "0640"; then
            status="$STATUS_FAIL"
            evidence="rsyslog FileCreateMode is ${file_mode} (expected 0640 or stricter)"
        else
            evidence="rsyslog FileCreateMode is ${file_mode}"
        fi
    done <<< "$entries"

    if [[ "$entries" == *"end unset" ]]; then
        evidence="\$FileCreateMode not set in rsyslog.conf"
    fi

    record_result "$id" "$status" "$evidence"
}

check_4_2_4() {
    local id="4.2.4"
    local status="$STATUS_PASS"
    local evidence=""

    _require_readable "$id" "/etc/rsyslog.conf" || return 0

    if ! file_exists "/etc/rsyslog.conf"; then
        status="$STATUS_SKIP"
        evidence="/etc/rsyslog.conf not found"
        record_result "$id" "$status" "$evidence"
        return
    fi

    local entries rules includes
    entries=$(_rsyslog_entries)
    rules=$(grep -cE '^(file|remote)' <<< "$entries") || true
    includes=$(grep -c '^include' <<< "$entries") || true

    if (( rules > 0 )); then
        evidence="Found ${rules} logging rule(s) in rsyslog.conf"
    elif (( includes > 0 )); then
        evidence="Logging configured via included config files (${includes} include directive(s))"
    else
        status="$STATUS_FAIL"
        evidence="No logging rules found in rsyslog.conf"
    fi

    record_result "$id" "$status" "$evidence"
}
