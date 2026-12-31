#!/usr/bin/env bash
# ©AngelaMos | 2026
# install.sh
#
# Installs cisaudit, a set of Bash scripts, into PREFIX (/usr/local without
# another word), and what it needs with the package manager. sudo or doas is
# only used where PREFIX cannot be written.
#
# The commands it prints for sudo have the full path: sudo searches a list of
# folders of its own, which has no place in a home directory, and on openSUSE
# not even /usr/local/bin. The tests are only named where python3 and the GNU
# tools are there.

set -euo pipefail
unset CDPATH

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

info()    { echo -e "${CYAN}[INFO]${NC} $1"; }
success() { echo -e "${GREEN}[OK]${NC} $1"; }
warn()    { echo -e "${YELLOW}[WARN]${NC} $1"; }
fail()    { echo -e "${RED}[FAIL]${NC} $1"; exit 1; }

PROJECT="cisaudit"
MIN_BASH_VERSION="4.2"
[[ -n "${HOME:-}" ]] || { unset HOME; export HOME=~; }
PREFIX="${PREFIX:-/usr/local}"
case "$PREFIX" in
    /*)      ;;
    \~|\~/*) PREFIX="${HOME}${PREFIX#\~}" ;;
    *)       PREFIX="${PWD}/${PREFIX}" ;;
esac
INSTALL_DIR="${PREFIX}/bin"
LIB_DIR="${PREFIX}/lib/${PROJECT}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

SUDO=""
if (( EUID != 0 )); then
    if   command -v sudo > /dev/null; then SUDO="sudo"
    elif command -v doas > /dev/null; then SUDO="doas"; fi
fi

usage() {
    cat << USAGE
install.sh: install ${PROJECT}

  ./install.sh [options]

Copies the tool to ${LIB_DIR} and links
${INSTALL_DIR}/${PROJECT} to it. Uses sudo, or doas where there is no sudo,
only when ${PREFIX} is not writable.
For another place: PREFIX="\$HOME/.local" ./install.sh

options:
  -h, --help     this help
USAGE
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -h|--help) usage; exit 0 ;;
        *) fail "unknown option: $1 (try --help)" ;;
    esac
done

is_ours() {
    local folder="$1"
    until [ -e "$folder" ]; do folder="$(dirname "$folder")"; done
    [ -O "$folder" ]
}

owner_of() {
    local folder="$1" owner
    until [ -e "$folder" ]; do folder="$(dirname "$folder")"; done
    owner="$(stat -Lc %U "$folder" 2>/dev/null || stat -Lf %Su "$folder")"
    if id "$owner" >/dev/null 2>&1; then printf '%s\n' "$owner"; fi
}

leave_the_folders_of_others() {
    local caller="${SUDO_USER:-}" tool="sudo" owner
    if [[ -z "$caller" ]]; then caller="${DOAS_USER:-}" tool="doas"; fi
    if (( EUID != 0 )) || [[ -z "$caller" ]] || is_ours "$PREFIX"; then return; fi

    owner=$(owner_of "$PREFIX")
    [[ "$owner" != "$caller" ]] \
        || fail "run this as ${caller}, without ${tool}; it asks for the rights of root where it needs them"
    [[ -n "$owner" ]] \
        || fail "${PREFIX} belongs to somebody without a name on this system; set PREFIX to another directory"
    fail "${PREFIX} belongs to ${owner}; run this with ${tool} -u ${owner} or set PREFIX to another directory"
}
leave_the_folders_of_others

echo -e "${BOLD}${CYAN}"
cat << 'BANNER'
   _____ ___ ____    _             _ _ _
  / ____|_ _/ ___|  / \  _   _  __| (_) |_
 | |     | |\___ \ / _ \| | | |/ _` | | __|
 | |___  | | ___) / ___ \ |_| | (_| | | |_
  \____|___|____/_/   \_\__,_|\__,_|_|\__|

  CIS Benchmark Compliance Auditor
BANNER
echo -e "${NC}"

check_bash_version() {
    if (( BASH_VERSINFO[0] * 100 + BASH_VERSINFO[1] < ${MIN_BASH_VERSION%.*} * 100 + ${MIN_BASH_VERSION#*.} )); then
        fail "Bash ${MIN_BASH_VERSION} or newer required (found ${BASH_VERSION})"
    fi
    success "Bash ${BASH_VERSION}"
}

install_packages() {
    if command -v apt-get &> /dev/null; then
        $SUDO apt-get update -qq || warn "apt-get update had errors, going on"
        $SUDO apt-get install -y "$@"
    elif command -v dnf &> /dev/null; then
        $SUDO dnf install -y "$@"
    elif command -v pacman &> /dev/null; then
        $SUDO pacman -S --needed --noconfirm "$@"
    elif command -v zypper &> /dev/null; then
        $SUDO zypper --non-interactive install "$@"
    elif command -v apk &> /dev/null; then
        $SUDO apk add "$@"
    elif command -v brew &> /dev/null; then
        brew install "$@"
    else
        return 1
    fi
}

missing_tools() {
    local tool
    for tool in grep awk sed find stat date uname; do
        command -v "$tool" &> /dev/null || echo "$tool"
    done
}

need_dependencies() {
    local tool missing
    local packages=()

    for tool in $(missing_tools); do
        case "$tool" in
            awk)      packages+=(gawk) ;;
            find)     packages+=(findutils) ;;
            grep|sed) packages+=("$tool") ;;
            *)        packages+=(coreutils) ;;
        esac
    done

    if [[ ${#packages[@]} -gt 0 ]]; then
        info "Installing ${packages[*]}"
        install_packages "${packages[@]}" || true
        hash -r
    fi
    missing=$(missing_tools)
    [[ -z "$missing" ]] || fail "Missing required tools: ${missing//$'\n'/ }"
    success "All dependencies found"
}

install_shellcheck() {
    if command -v shellcheck &> /dev/null; then
        success "shellcheck found (optional, for development)"
        return
    fi

    info "shellcheck not found (optional, for linting)"
    [[ -t 0 ]] || return 0

    local answer=""
    read -rp "Install shellcheck for development? [y/N] " answer || true
    if [[ "${answer,,}" != "y" ]]; then
        return
    fi

    local package="shellcheck"
    if command -v dnf &> /dev/null || command -v zypper &> /dev/null; then
        package="ShellCheck"
    fi
    if install_packages "$package"; then
        success "shellcheck installed"
    else
        warn "Could not install shellcheck, install it manually"
    fi
}

prefix_is_writable() {
    local dir
    mkdir -p "${INSTALL_DIR}" "${LIB_DIR}" 2>/dev/null || return 1
    for dir in "${INSTALL_DIR}" "${LIB_DIR}" "${LIB_DIR%/*}"; do
        [[ -w "$dir" ]] || return 1
    done
}

in_prefix() {
    if [[ "$USE_SUDO" == "true" ]]; then
        "$SUDO" "$@"
    else
        "$@"
    fi
}

install_files() {
    USE_SUDO="false"
    if (( EUID == 0 )); then umask 022; fi
    if ! prefix_is_writable; then
        [[ -n "$SUDO" ]] \
            || fail "${PREFIX} is not writable: run as root or set PREFIX to another directory"
        info "${PREFIX} is not writable, using ${SUDO}"
        USE_SUDO="true"
        umask 022
    fi

    in_prefix mkdir -p "${INSTALL_DIR}" "${LIB_DIR%/*}"
    in_prefix rm -rf "${LIB_DIR:?}"
    in_prefix cp -R "${SCRIPT_DIR}/src" "${LIB_DIR}"
    in_prefix chmod -R a+rX,go-w "${LIB_DIR}"
    in_prefix chmod a+x "${LIB_DIR}/cisaudit.sh"
    in_prefix ln -sfn "${LIB_DIR}/cisaudit.sh" "${INSTALL_DIR}/${PROJECT}"
    success "Installed ${INSTALL_DIR}/${PROJECT}"
}

verify_install() {
    local output found

    output=$("${INSTALL_DIR}/${PROJECT}" --version 2>&1) \
        || fail "${INSTALL_DIR}/${PROJECT} does not start: ${output}"
    success "Verification passed: ${output}"

    COMMAND=$(printf '%q' "${INSTALL_DIR}/${PROJECT}")
    found=$(command -v "${PROJECT}") || true
    if [[ -z "$found" ]]; then
        warn "${INSTALL_DIR} is not in your PATH"
    elif [[ "$found" -ef "${INSTALL_DIR}/${PROJECT}" ]]; then
        COMMAND="$PROJECT"
    else
        warn "${found} comes first in your PATH"
    fi
}

as_root_command() {
    if (( EUID == 0 )); then
        if   [[ "${SUDO_USER:-root}" != root ]]; then echo "sudo ${COMMAND}"
        elif [[ "${DOAS_USER:-root}" != root ]]; then echo "doas ${COMMAND}"
        else echo "$COMMAND"; fi
    elif [[ "$USE_SUDO" == "true"
        && "$("$SUDO" sh -c "command -v ${PROJECT}")" -ef "${INSTALL_DIR}/${PROJECT}" ]]; then
        echo "${SUDO} ${PROJECT}"
    else
        echo "${SUDO:+$SUDO }$(printf '%q' "${INSTALL_DIR}/${PROJECT}")"
    fi
}

check_bash_version
need_dependencies
install_files
verify_install
install_shellcheck

AUDIT=$(as_root_command)
CLONE=$(printf '%q' "$SCRIPT_DIR")

echo ""
echo -e "${GREEN}${BOLD}Installation complete!${NC}"
echo ""
if (( EUID != 0 )) && [[ -z "$SUDO" ]]; then
    warn "Neither sudo nor doas is here. Run the first three commands in a root shell"
fi
echo -e "${BOLD}Usage:${NC}"
echo "  ${AUDIT}"
echo "  ${AUDIT} -l 1 -f json -o report.json"
echo "  ${AUDIT} -f html -o report.html"
echo "  ${COMMAND} -t ${CLONE}/testdata/fixtures -f terminal"
echo "  ${COMMAND} --list-controls"
echo ""

if command -v python3 > /dev/null && stat --version &> /dev/null; then
    TESTS="bash tests/test_runner.sh"
    if (cd "$SCRIPT_DIR" && just --summary) &> /dev/null; then TESTS="just test"; fi
    echo -e "${BOLD}Run tests:${NC}"
    echo "  cd ${CLONE} && ${TESTS}"
    echo ""
fi
