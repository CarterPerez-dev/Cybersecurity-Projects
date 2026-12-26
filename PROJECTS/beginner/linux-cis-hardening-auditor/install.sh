#!/usr/bin/env bash
# ©AngelaMos | 2026
# install.sh

set -euo pipefail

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
PREFIX="${PREFIX:-/usr/local}"
[[ "$PREFIX" == /* ]] || PREFIX="${PWD}/${PREFIX}"
INSTALL_DIR="${PREFIX}/bin"
LIB_DIR="${PREFIX}/lib/${PROJECT}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

usage() {
    cat << USAGE
install.sh: install ${PROJECT}

  ./install.sh [options]

Copies the tool to ${LIB_DIR} and links
${INSTALL_DIR}/${PROJECT} to it. Uses sudo only when ${PREFIX} is not writable.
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

as_root() {
    if (( EUID == 0 )); then
        "$@"
    else
        sudo "$@"
    fi
}

install_packages() {
    if command -v apt-get &> /dev/null; then
        as_root apt-get update -qq || warn "apt-get update had errors, going on"
        as_root apt-get install -y "$@"
    elif command -v dnf &> /dev/null; then
        as_root dnf install -y "$@"
    elif command -v pacman &> /dev/null; then
        as_root pacman -S --needed --noconfirm "$@"
    elif command -v zypper &> /dev/null; then
        as_root zypper --non-interactive install "$@"
    elif command -v apk &> /dev/null; then
        as_root apk add "$@"
    elif command -v brew &> /dev/null; then
        brew install "$@"
    else
        return 1
    fi
}

missing_tools() {
    local tool
    for tool in grep awk sed stat date uname; do
        command -v "$tool" &> /dev/null || echo "$tool"
    done
}

need_dependencies() {
    local tool missing
    local packages=()

    for tool in $(missing_tools); do
        case "$tool" in
            awk)      packages+=(gawk) ;;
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
        sudo "$@"
    else
        "$@"
    fi
}

install_files() {
    USE_SUDO="false"
    if ! prefix_is_writable; then
        command -v sudo > /dev/null \
            || fail "${PREFIX} is not writable: run as root or set PREFIX to another directory"
        info "${PREFIX} is not writable, using sudo"
        USE_SUDO="true"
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

    found=$(command -v "${PROJECT}") || true
    if [[ -z "$found" ]]; then
        warn "${INSTALL_DIR} is not in your PATH"
    elif [[ "$found" != "${INSTALL_DIR}/${PROJECT}" ]]; then
        warn "${found} comes first in your PATH"
    fi
}

# sudo searches a list of folders of its own, which has no place in a home
# directory and on openSUSE not even /usr/local/bin
as_root_command() {
    if (( EUID == 0 )); then
        echo "${PROJECT}"
    elif [[ "$USE_SUDO" == "true" ]] && sudo sh -c "command -v ${PROJECT}" > /dev/null; then
        echo "sudo ${PROJECT}"
    else
        echo "sudo \"\$(command -v ${PROJECT})\""
    fi
}

check_bash_version
need_dependencies
install_files
verify_install
install_shellcheck

AUDIT=$(as_root_command)
TESTS="bash tests/test_runner.sh"
if command -v just > /dev/null; then TESTS="just test"; fi

echo ""
echo -e "${GREEN}${BOLD}Installation complete!${NC}"
echo ""
echo -e "${BOLD}Usage:${NC}"
echo "  ${AUDIT}"
echo "  ${AUDIT} -l 1 -f json -o report.json"
echo "  ${AUDIT} -f html -o report.html"
echo "  cisaudit -t testdata/fixtures -f terminal"
echo "  cisaudit --list-controls"
echo ""
echo -e "${BOLD}Run tests:${NC}"
echo "  ${TESTS}"
echo ""
