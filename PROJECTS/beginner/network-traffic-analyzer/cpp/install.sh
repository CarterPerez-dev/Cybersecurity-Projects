#!/usr/bin/env bash
set -euo pipefail

BIN_DIR="$HOME/.local/bin"

usage() {
    cat <<'USAGE'
install.sh: build the network traffic analyzer in this folder

  ./install.sh [options]

Installs a compiler, the libraries, and just with your package manager, using
sudo. The program itself stays in build/release.

options:
  -h, --help     this help

environment:
  CXX            the compiler to use, as in CXX=g++-13 ./install.sh
USAGE
}

while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help) usage; exit 0 ;;
        *) echo "unknown option: $1 (try --help)" >&2; exit 1 ;;
    esac
done

as_root() {
    if [ "$(id -u)" -eq 0 ]; then
        "$@"
    elif command -v sudo &>/dev/null; then
        sudo "$@"
    elif command -v doas &>/dev/null; then
        doas "$@"
    else
        echo "Installing packages takes root. Install sudo, or run this as root."
        exit 1
    fi
}

install_deps() {
    echo "==> Installing build dependencies..."
    if command -v apt &>/dev/null; then
        as_root apt update || echo "==> Continuing with the package lists that are already there."
        as_root apt install -y git libboost-program-options-dev libpcap-dev cmake ninja-build g++ clang-tidy clang-format
    elif command -v dnf &>/dev/null; then
        as_root dnf install -y git boost-devel libpcap-devel cmake ninja-build gcc-c++ clang-tools-extra
    elif command -v pacman &>/dev/null; then
        as_root pacman -S --needed --noconfirm git boost boost-libs libpcap cmake ninja gcc clang || {
            echo "If the package lists are too old, update the system with 'pacman -Syu', then run this again."
            exit 1
        }
    elif command -v zypper &>/dev/null; then
        as_root zypper --non-interactive install git libboost_program_options-devel libpcap-devel cmake ninja gcc-c++ clang-tools
    elif command -v apk &>/dev/null; then
        as_root apk add git boost-dev libpcap-dev cmake samurai g++ clang-extra-tools
    else
        echo "Unsupported package manager. Install manually: git, just, boost, libpcap, cmake 3.20+, ninja, g++ 13+, clang-tidy, clang-format"
        echo "Then run 'just build'."
        exit 1
    fi
    echo "==> Dependencies ready."
}

install_just() {
    if command -v just &>/dev/null; then
        echo "==> just already installed, skipping."
        return
    fi

    echo "==> Installing just..."
    if command -v apt &>/dev/null; then
        as_root apt install -y just || download_just
    elif command -v dnf &>/dev/null; then
        as_root dnf install -y just
    elif command -v pacman &>/dev/null; then
        as_root pacman -S --needed --noconfirm just
    elif command -v zypper &>/dev/null; then
        as_root zypper --non-interactive install just
    elif command -v apk &>/dev/null; then
        as_root apk add just
    fi
}

download_just() {
    mkdir -p "$BIN_DIR"
    curl --proto '=https' --tlsv1.2 -sSf https://just.systems/install.sh | bash -s -- --to "$BIN_DIR" --tag 1.60.0
}

check_compiler() {
    local compiler="${CXX:-g++}"
    if ! echo '#include <format>' | "$compiler" -std=c++20 -fsyntax-only -x c++ - &>/dev/null; then
        echo "$compiler cannot compile this. The code uses <format>, which needs GCC 13 or newer."
        echo "Ubuntu 24.04, Debian 13, Alpine 3.21, and current Fedora, Arch, and openSUSE Tumbleweed releases have it."
        echo "If you have it next to an older one, run: CXX=g++-13 ./install.sh"
        exit 1
    fi
}

build() {
    echo "==> Configuring..."
    cmake --preset release
    echo "==> Building..."
    cmake --build build/release --target network-traffic-analyzer
    echo ""
    echo "Setup complete! Run 'just' to see available commands."
    if ! command -v just &>/dev/null; then
        echo "just was installed to $BIN_DIR, which is not in your PATH. Add it with:"
        echo "  export PATH=\"$BIN_DIR:\$PATH\""
    fi
}

cd "$(dirname "${BASH_SOURCE[0]}")"
install_deps
install_just
check_compiler
build
