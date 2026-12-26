#!/usr/bin/env bash
# ©AngelaMos | 2026
# install.sh

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

OS_RELEASE="${OS_RELEASE:-/etc/os-release}"
MOUNTS="${MOUNTS:-/proc/mounts}"
SYSTEM_PYTHON="${SYSTEM_PYTHON:-/usr/bin/python3}"
VENV_PYTHON=.venv/bin/python

info() { echo -e "${GREEN}[+]${NC} $1"; }
warn() { echo -e "${YELLOW}[!]${NC} $1"; }
fail() { echo -e "${RED}[-]${NC} $1"; exit 1; }

check_root() {
    if [[ $EUID -ne 0 ]]; then
        warn "Some steps require root. You may be prompted for sudo."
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
        *) echo "unknown" ;;
    esac
}

warn_headers() {
    warn "Could not install the headers for kernel $1."
    warn "BCC compiles the probes with them unless the kernel provides its own."
}

install_system_deps() {
    local kernel pkgbase
    kernel=$(uname -r)

    case "$(detect_family)" in
        debian)
            info "Detected Debian-based system"
            sudo apt-get update -qq
            sudo apt-get install -y -qq python3-bpfcc
            sudo apt-get install -y -qq "linux-headers-$kernel" \
                || warn_headers "$kernel"
            ;;
        fedora)
            info "Detected Fedora or RHEL-based system"
            sudo dnf install -y python3-bcc
            sudo dnf install -y "kernel-devel-$kernel" \
                || warn_headers "$kernel"
            ;;
        arch)
            info "Detected Arch-based system"
            pkgbase=$(cat "/usr/lib/modules/$kernel/pkgbase" 2>/dev/null || echo linux)
            sudo pacman -S --needed --noconfirm python-bcc
            sudo pacman -S --needed --noconfirm "$pkgbase-headers" \
                || warn_headers "$kernel"
            ;;
        *)
            warn "Unknown distribution. Install the BCC Python bindings and the"
            warn "headers for kernel $kernel with your package manager."
            ;;
    esac
}

install_python_deps() {
    if ! command -v uv &>/dev/null; then
        info "Installing uv..."
        curl -LsSf https://astral.sh/uv/install.sh | sh
        export PATH="$HOME/.local/bin:$PATH"
    fi

    info "Installing Python dependencies with uv..."
    uv sync --no-dev
}

# The bcc package on PyPI is an unrelated project. BCC comes from the
# distribution and only for its own Python, so the environment links to it.
link_bcc() {
    local python package="" site
    for python in "$SYSTEM_PYTHON" python3; do
        package=$("$python" -c 'import bcc; print(bcc.__path__[0])' 2>/dev/null) \
            && break
    done
    [[ -n $package ]] \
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
