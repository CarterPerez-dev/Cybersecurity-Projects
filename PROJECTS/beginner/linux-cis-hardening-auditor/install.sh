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

check_dependencies() {
    local deps=(grep awk sed stat date uname)
    local missing=()

    for dep in "${deps[@]}"; do
        if ! command -v "$dep" &> /dev/null; then
            missing+=("$dep")
        fi
    done

    if [[ ${#missing[@]} -gt 0 ]]; then
        fail "Missing required tools: ${missing[*]}"
    fi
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

    if command -v apt-get &> /dev/null; then
        sudo apt-get install -y shellcheck
    elif command -v dnf &> /dev/null; then
        sudo dnf install -y ShellCheck
    elif command -v pacman &> /dev/null; then
        sudo pacman -S --noconfirm shellcheck
    elif command -v brew &> /dev/null; then
        brew install shellcheck
    else
        warn "Could not detect package manager — install shellcheck manually"
        return
    fi
    success "shellcheck installed"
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

check_bash_version
check_dependencies
install_files
verify_install
install_shellcheck

echo ""
echo -e "${GREEN}${BOLD}Installation complete!${NC}"
echo ""
echo -e "${BOLD}Usage:${NC}"
echo "  sudo cisaudit"
echo "  sudo cisaudit -l 1 -f json -o report.json"
echo "  sudo cisaudit -f html -o report.html"
echo "  cisaudit -t testdata/fixtures -f terminal"
echo "  cisaudit --list-controls"
echo ""
echo -e "${BOLD}Run tests:${NC}"
echo "  just test"
echo ""
