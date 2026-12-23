#!/usr/bin/env bash
# ©AngelaMos | 2026
# utils.sh
#
# Shared utility functions for logging and system inspection
#
# Provides ANSI-colored log helpers (info, warn, fail) that
# respect the QUIET flag, inline progress display with carriage-return
# clearing, root privilege detection, and OS identification from
# /etc/os-release. Wraps all filesystem access through SYSROOT so
# checks work against both the live system and test fixture
# directories: file_exists, dir_exists, read_file, get_sysctl (proc
# tree then sysctl fallback), run_cmd (blocks in test mode), and
# dpkg/systemctl wrappers. unreadable_path finds what keeps the current
# user from reading a file, so that a check does not take it for an
# empty one. external_listeners lists the sockets that other hosts can
# reach. range_error and mode_exceeds compare numbers and file modes
# that come from the audited system, join_list keeps long lists in
# evidence short, and printable keeps the terminal from acting on text
# that was read from a file: it replaces control characters, and
# everything outside ASCII when is_utf8 finds that the text is not
# UTF-8.
#
# Connects to:
#   lib/constants.sh - ANSI color codes, EXIT_FAIL, EVIDENCE_LIST_LIMIT,
#                       UTF8_C1_CONTROLS, ENABLED_SERVICES_DIR
#   checks/*.sh      - check functions call file_exists, get_sysctl,
#                       package_is_installed, service_is_enabled, etc.

_log() { printf '%b%s%b %s\n' "$1" "$2" "$RESET" "$3" >&2; }
info() { [[ "$QUIET" == "true" ]] || _log "$CYAN" "[*]" "$1"; }
warn() { [[ "$QUIET" == "true" ]] || _log "$YELLOW" "[!]" "$1"; }
fail() { _log "$RED" "[x]" "$1"; exit "${2:-$EXIT_FAIL}"; }

progress() {
    [[ "$QUIET" == "true" ]] && return
    printf "\r${DIM}[%s] Checking: %s${RESET}%s" "$1" "$2" "$(printf '%40s' '')" >&2
}

clear_progress() {
    [[ "$QUIET" == "true" ]] && return
    printf "\r%80s\r" "" >&2
}

check_root() {
    if [[ $EUID -ne 0 && "$SYSROOT" == "/" ]]; then
        warn "Running without root privileges — some checks will be skipped"
    fi
}

is_utf8() {
    local LC_ALL=C

    # The target is UTF-16 because iconv lets code points that do not
    # exist pass from UTF-8 to UTF-8, and a JSON parser does not.
    [[ "$1" != *[^[:ascii:]]* ]] || iconv -f UTF-8 -t UTF-16 <<< "$1" &> /dev/null
}

printable() {
    local LC_ALL=C
    local text="$1"

    is_utf8 "$text" || text="${text//[^[:ascii:]]/?}"
    text="${text//$UTF8_C1_CONTROLS/?}"
    printf '%s' "${text//[[:cntrl:]]/?}"
}

_os_release_value() {
    local value
    value=$(sed -n "s/^${1}=//p" "${SYSROOT}/etc/os-release" 2>/dev/null | tail -1 | tr -d "\"'") || true
    printable "${value:-unknown}"
}

detect_os() {
    DETECTED_ID=$(_os_release_value "ID")
    DETECTED_VERSION=$(_os_release_value "VERSION_ID")
}

run_cmd() {
    if [[ "$SYSROOT" != "/" ]]; then
        return 1
    fi
    "$@" 2>/dev/null
}

file_exists() {
    [[ -f "${SYSROOT}${1}" ]]
}

dir_exists() {
    [[ -d "${SYSROOT}${1}" ]]
}

unreadable_path() {
    local pattern path

    for pattern in "$@"; do
        # shellcheck disable=SC2231 # the pattern must expand
        for path in "${SYSROOT}"$pattern; do
            while [[ ! -e "$path" && "$path" == */* ]]; do
                path="${path%/*}"
            done
            if [[ ! -r "$path" ]] || [[ -d "$path" && ! -x "$path" ]]; then
                echo "${path#"$SYSROOT"}"
                return 0
            fi
        done
    done

    return 1
}

read_file() {
    local path="${SYSROOT}${1}"
    if [[ -f "$path" && -r "$path" ]]; then
        cat "$path"
    else
        return 1
    fi
}

get_sysctl() {
    local param="$1"
    local proc_path="${SYSROOT}/proc/sys/${param//\.//}"
    if [[ -r "$proc_path" ]]; then
        cat "$proc_path"
        return 0
    fi

    if run_cmd sysctl -n "$param"; then
        return 0
    fi

    return 1
}

service_is_enabled() {
    local link="${SYSROOT}${ENABLED_SERVICES_DIR}/${1}.service"

    if [[ "$SYSROOT" == "/" ]]; then
        run_cmd systemctl is-enabled --quiet "$1"
    else
        [[ -L "$link" || -f "$link" ]]
    fi
}

service_is_active() {
    run_cmd systemctl is-active --quiet "$1"
}

package_is_installed() {
    # shellcheck disable=SC2016 # ${Status} is dpkg-query template syntax, not shell expansion
    [[ "$(run_cmd dpkg-query -W -f='${Status}' "$1")" == *"install ok installed"* ]]
}

external_listeners() {
    local sockets
    sockets=$(run_cmd ss -tulnH) || return 1

    awk '
        NF {
            address = port = $5
            sub(/.*:/, "", port)
            sub(/:[^:]*$/, "", address)
            sub(/%.*/, "", address)
            if (address !~ /^(127\.|\[::1\]$|\[::ffff:127\.)/) {
                print $1, port
            }
        }' <<< "$sockets" | sort -u -k1,1 -k2,2n
}

range_error() {
    local value="$1"
    local min="$2"
    local max="${3:-}"

    # Shell arithmetic executes $(...) inside the value of a variable, so
    # nothing but a plain number may reach the comparisons below.
    if [[ ! "$value" =~ ^[+-]?(0[0-7]{0,9}|[1-9][0-9]{0,8})$ ]]; then
        echo "not a valid number"
    elif (( value < min )); then
        echo "expected ${min} or more"
    elif [[ -n "$max" ]] && (( value > max )); then
        echo "expected ${max} or less"
    fi
}

join_list() {
    local joined
    joined=$(printf ', %s' "${@:1:EVIDENCE_LIST_LIMIT}")
    if (( $# > EVIDENCE_LIST_LIMIT )); then
        joined+=" and $(( $# - EVIDENCE_LIST_LIMIT )) more"
    fi
    echo "${joined:2}"
}

mode_exceeds() {
    local mode="$1"
    local limit="$2"
    (( (8#$mode & ~8#$limit) != 0 ))
}
