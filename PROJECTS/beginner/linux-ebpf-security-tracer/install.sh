#!/usr/bin/env bash
# ©AngelaMos | 2026
# install.sh
#
# Sets the tracer up in this folder: kernel headers and BCC from the
# distribution, uv, and an environment for Python
#
# The package bcc on PyPI is an unrelated project. BCC comes from the
# distribution and only for its own Python, so the environment uses that Python
# and links to it.

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

if [[ -z ${HOME:-} ]]; then
    unset HOME
    export HOME=~
fi

OS_RELEASE="${OS_RELEASE:-/etc/os-release}"
MOUNTS="${MOUNTS:-/proc/mounts}"
MODULES="${MODULES:-/lib/modules}"
SYSTEM_PYTHON="${SYSTEM_PYTHON:-/usr/bin/python3}"
VENV_PYTHON=.venv/bin/python
UV_DIR="$HOME/.local/bin"

info() { echo -e "${GREEN}[+]${NC} $1"; }
warn() { echo -e "${YELLOW}[!]${NC} $1"; }
fail() { echo -e "${RED}[-]${NC} $1"; exit 1; }

usage() {
    cat <<USAGE
install.sh: set up the eBPF security tracer in this folder

  ./install.sh [options]

Installs the BCC Python bindings and the headers for your kernel with the
package manager of your distribution, using sudo. uv is downloaded if there is
none that runs, and creates the project's environment in .venv.

options:
  -h, --help     this help
USAGE
}

as_root() {
    if [[ $(id -u) -eq 0 ]]; then
        "$@"
    elif command -v sudo &>/dev/null; then
        sudo "$@"
    elif command -v doas &>/dev/null; then
        doas "$@"
    else
        fail "Installing packages takes root. Install sudo, or run this as root."
    fi
}

check_root() {
    if [[ $(id -u) -ne 0 ]]; then
        warn "Some steps require root. You may be prompted for your password."
    fi
}

check_kernel() {
    local version
    version=$(uname -r | cut -d. -f1-2)
    local major minor
    major=$(echo "$version" | cut -d. -f1)
    minor=$(echo "$version" | cut -d. -f2)

    if [[ $major -lt 5 ]] || { [[ $major -eq 5 ]] && [[ $minor -lt 8 ]]; }; then
        fail "Kernel $version detected. Requires Linux 5.8+ for ring buffer support."
    fi
    info "Kernel version $(uname -r) meets requirements (5.8+)"
}

detect_family() {
    local ids=""
    if [[ -f $OS_RELEASE ]]; then
        ids=$(sed -nE 's/^ID(_LIKE)?=//p' "$OS_RELEASE" | tr "\"'\n" "   ")
    fi

    case " $ids " in
        *" debian "*|*" ubuntu "*) echo "debian" ;;
        *" fedora "*|*" rhel "*) echo "fedora" ;;
        *" arch "*) echo "arch" ;;
        *" suse "*) echo "suse" ;;
        *" alpine "*) echo "alpine" ;;
        *) echo "unknown" ;;
    esac
}

install_packages() {
    case "$(detect_family)" in
        debian) as_root apt-get install -y -qq "$@" ;;
        fedora) as_root dnf install -y "$@" ;;
        arch)   as_root pacman -S --needed --noconfirm "$@" ;;
        suse)   as_root zypper --non-interactive install "$@" ;;
        alpine) as_root apk add "$@" ;;
        *)      return 1 ;;
    esac
}

find_bcc() {
    local python
    for python in "$SYSTEM_PYTHON" python3; do
        "$python" -c 'import bcc; print(bcc.__path__[0])' 2>/dev/null && return
    done
    return 1
}

install_system_deps() {
    local kernel bindings headers advice="The lines above say why."
    kernel=$(uname -r)

    case "$(detect_family)" in
        debian)
            info "Detected Debian-based system"
            as_root apt-get update -qq \
                || warn "Not all package lists could be updated. Continuing with the ones that are there."
            bindings="python3-bpfcc"
            headers="linux-headers-$kernel"
            ;;
        fedora)
            info "Detected Fedora or RHEL-based system"
            bindings="python3-bcc"
            headers="kernel-devel-$kernel"
            ;;
        arch)
            info "Detected Arch-based system"
            bindings="python-bcc"
            headers="$(cat "$MODULES/$kernel/pkgbase" 2>/dev/null || echo linux)-headers"
            advice="If the package lists are too old, update the system with 'pacman -Syu', then run this again."
            ;;
        suse)
            info "Detected SUSE-based system"
            bindings="python3-bcc"
            headers="kernel-${kernel##*-}-devel"
            ;;
        alpine)
            info "Detected Alpine-based system"
            bindings="py3-bcc"
            headers="linux-${kernel##*-}-dev"
            ;;
        *)
            warn "Unknown distribution. Install the BCC Python bindings and the"
            warn "headers for kernel $kernel with your package manager."
            return
            ;;
    esac

    if ! install_packages "$bindings"; then
        find_bcc >/dev/null || fail "$bindings could not be installed. $advice"
        warn "The package manager reported a problem, but BCC is in place."
    fi
    if ! install_packages "$headers" && [[ ! -d $MODULES/$kernel/build ]]; then
        warn "Could not install the headers for kernel $kernel."
        warn "BCC compiles the probes with them unless the kernel provides its own."
    fi
}

install_uv() {
    local tool
    local -a missing=()
    for tool in curl tar gzip; do
        command -v "$tool" &>/dev/null || missing+=("$tool")
    done
    if [[ ${#missing[@]} -gt 0 ]]; then
        info "Installing what the download of uv takes: ${missing[*]}"
        install_packages "${missing[@]}" || true
    fi

    info "Installing uv..."
    export PATH="$UV_DIR:$PATH"
    if ! curl -LsSf https://astral.sh/uv/install.sh | UV_INSTALL_DIR="$UV_DIR" sh; then
        uv --version &>/dev/null \
            || fail "uv could not be installed. The lines above say why."
        warn "The installer of uv reported a problem, but uv is in place and runs."
    fi
}

install_python_deps() {
    uv --version &>/dev/null || install_uv
    info "Installing Python dependencies with uv..."
    uv sync --no-dev
}

link_bcc() {
    local package site
    package=$(find_bcc) \
        || fail "BCC is not usable. See why with: $SYSTEM_PYTHON -c 'import bcc'"
    site=$("$VENV_PYTHON" -c 'import sysconfig; print(sysconfig.get_path("purelib"))')
    ln -sfn "$package" "$site/bcc"
}

verify_install() {
    info "Verifying installation..."

    "$VENV_PYTHON" -c "import bcc" \
        || fail "The project environment cannot import bcc."
    info "BCC Python bindings: OK"

    if grep -qE ' (tracefs|debugfs) ' "$MOUNTS"; then
        info "Tracing filesystem: OK"
    else
        warn "Tracing filesystem not mounted. Try: sudo mount -t debugfs debugfs /sys/kernel/debug"
    fi
}

main() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -h|--help) usage; exit 0 ;;
            *) fail "unknown option: $1 (try --help)" ;;
        esac
    done

    cd "$(dirname "${BASH_SOURCE[0]}")"
    info "eBPF Security Tracer - Installation"
    echo ""
    check_root
    check_kernel
    install_system_deps
    install_python_deps
    link_bcc
    verify_install
    echo ""
    info "Installation complete. Run with: sudo .venv/bin/ebpf-tracer"
}

main "$@"
