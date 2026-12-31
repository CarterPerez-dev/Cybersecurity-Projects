#!/usr/bin/env bash
# install.sh
#
# Builds the analyzer in this folder, after installing a compiler, the
# libraries and just with the package manager
#
# A problem of the package manager does not end the run, because what is there
# may be enough. A build that fails is tried once more with the folders of the
# system only: a cmake or a compiler that comes first in the PATH can fail where
# the packages work.

set -euo pipefail

if [ -z "${HOME:-}" ]; then
    unset HOME
    export HOME=~
fi

BIN_DIR="$HOME/.local/bin"
SYSTEM_PATH="/usr/sbin:/usr/bin:/sbin:/bin"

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
    fi || echo "==> The package manager reported a problem. Continuing with what is there."
}

check_tools() {
    local tool
    for tool in cmake ninja; do
        if ! command -v "$tool" &>/dev/null; then
            echo "$tool is missing and could not be installed. The lines above say why."
            exit 1
        fi
    done
}

has_just() {
    just --version &>/dev/null
}

install_just() {
    if has_just; then
        echo "==> just already installed, skipping."
        return
    fi

    echo "==> Installing just..."
    if command -v apt &>/dev/null; then
        as_root apt install -y just || has_just || download_just
    elif command -v dnf &>/dev/null; then
        as_root dnf install -y just
    elif command -v pacman &>/dev/null; then
        as_root pacman -S --needed --noconfirm just
    elif command -v zypper &>/dev/null; then
        as_root zypper --non-interactive install just
    elif command -v apk &>/dev/null; then
        as_root apk add just
    fi || echo "==> The lines above say what went wrong with just. The build does not need it."
}

download_just() {
    command -v curl &>/dev/null || as_root apt install -y curl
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

configure_and_compile() {
    cmake --preset release && cmake --build build/release --target network-traffic-analyzer
}

build() {
    echo "==> Building..."
    if ! configure_and_compile; then
        echo "==> That failed. Trying again with the tools from your package manager only..."
        rm -rf build/release
        if ! PATH="$SYSTEM_PATH" configure_and_compile; then
            echo "The build failed. The lines above say why."
            exit 1
        fi
        echo "==> That worked, so a build tool that comes first in your PATH does not, and 'just build' would use that one."
    fi

    echo ""
    echo "Setup complete! The program is build/release/network-traffic-analyzer."
    if has_just; then
        echo "Run 'just' to see available commands."
    elif [ -x "$BIN_DIR/just" ]; then
        echo "just was installed to $BIN_DIR, which is not in your PATH. Add it with:"
        echo "  export PATH=\"$BIN_DIR:\$PATH\""
        echo "Then run 'just' to see available commands."
    fi
}

cd "$(dirname "${BASH_SOURCE[0]}")"
install_deps
check_tools
install_just
check_compiler
build
