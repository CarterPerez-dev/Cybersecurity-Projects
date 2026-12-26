#!/usr/bin/env bash
# ©AngelaMos | 2026
# install.sh
#
# Builds the PKCS#11 module in this folder, tests it, and loads it with
# OpenSC. Missing system packages are installed, and a Zig of the version the
# code is written for is downloaded if yours is another one.

set -euo pipefail

# ============================================================================
# CONFIG
# ============================================================================
ZIG_VERSION="0.17.1"
ZIG_SHA256_X86_64="3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a"
ZIG_SHA256_AARCH64="a1546d5646eb184437918d6635ca6b762a0e889eac09cef720ee7a1ed3fe7795"
ZIG_CACHE="${XDG_CACHE_HOME:-$HOME/.cache}/zig-${ZIG_VERSION}"
MODULE="zig-out/lib/libhsm.so"

# ============================================================================
# Colors
# ============================================================================
if [ -t 2 ] && [ -z "${NO_COLOR:-}" ]; then
    DIM=$'\033[2m'; RED=$'\033[31m'; GREEN=$'\033[32m'
    YELLOW=$'\033[33m'; CYAN=$'\033[36m'; RESET=$'\033[0m'
else
    DIM=""; RED=""; GREEN=""; YELLOW=""; CYAN=""; RESET=""
fi

info() { printf '%s\n' "  ${CYAN}+${RESET} $*" >&2; }
ok()   { printf '%s\n' "  ${GREEN}+${RESET} $*" >&2; }
warn() { printf '%s\n' "  ${YELLOW}!${RESET} $*" >&2; }
die()  { printf '%s\n' "  ${RED}x $*${RESET}" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

TMP_DIR=""
finish() {
    local status=$?
    if [ -n "$TMP_DIR" ]; then rm -rf "$TMP_DIR"; fi
    if [ "$status" -ne 0 ]; then printf '%s\n' "${RED}x setup failed${RESET}" >&2; fi
}
trap finish EXIT

banner() {
    printf '%s' "${CYAN}" >&2
    cat >&2 <<'ART'

  ██╗  ██╗███████╗███╗   ███╗
  ██║  ██║██╔════╝████╗ ████║
  ███████║███████╗██╔████╔██║
  ██╔══██║╚════██║██║╚██╔╝██║
  ██║  ██║███████║██║ ╚═╝ ██║
  ╚═╝  ╚═╝╚══════╝╚═╝     ╚═╝
ART
    printf '%s\n\n' "${RESET}  ${DIM}hsm emulator, a pkcs#11 v2.40 module in zig${RESET}" >&2
}

# ============================================================================
# Options
# ============================================================================
usage() {
    cat >&2 <<USAGE
install.sh: build, test, and load the PKCS#11 module in this folder

  ./install.sh [options]

options:
  -h, --help     this help

Missing system packages are installed, with sudo if you are not root.
Zig ${ZIG_VERSION} goes to ${ZIG_CACHE}
if yours is another version. The module stays in this folder.
USAGE
}
while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help) usage; exit 0 ;;
        *) die "unknown option: $1 (try --help)" ;;
    esac
done

# ============================================================================
# Privilege + package-manager fan
# ============================================================================
SUDO=""
if [ "$(id -u)" -ne 0 ] && have sudo; then
    SUDO="sudo"
fi

pkg_install() {
    info "installing $*"
    if   have apt-get; then $SUDO apt-get update -y || warn "apt update had errors; continuing"
                            $SUDO apt-get install -y --no-install-recommends "$@"
    elif have dnf;     then $SUDO dnf install -y "$@"
    elif have pacman;  then $SUDO pacman -S --needed --noconfirm "$@"
    elif have zypper;  then $SUDO zypper install -y "$@"
    elif have apk;     then $SUDO apk add "$@"
    else die "no known package manager. Install manually: $*"; fi
}

download() {
    if   have curl; then curl -fsSL "$1" -o "$2" || return 1
    elif have wget; then wget -qO "$2" "$1" || return 1
    else die "need curl or wget"; fi
}

# ============================================================================
# Dependencies
# ============================================================================
need_zig() {
    local machine sha256 name current=""
    if have zig; then current="$(zig version 2>/dev/null)" || current=""; fi
    if [ "$current" = "$ZIG_VERSION" ]; then ok "Zig $current"; return; fi
    if [ -n "$current" ]; then
        warn "zig $current is not the $ZIG_VERSION this code is written for"
    fi

    case "$(uname -m)" in
        x86_64|amd64)  machine="x86_64";  sha256="$ZIG_SHA256_X86_64" ;;
        aarch64|arm64) machine="aarch64"; sha256="$ZIG_SHA256_AARCH64" ;;
        *) die "unsupported arch: $(uname -m)" ;;
    esac
    name="zig-${machine}-linux-${ZIG_VERSION}"
    if [ ! -x "$ZIG_CACHE/zig" ]; then
        if ! have xz; then
            if have apt-get; then pkg_install xz-utils; else pkg_install xz; fi
        fi
        info "downloading Zig ${ZIG_VERSION}"
        download "https://ziglang.org/download/${ZIG_VERSION}/${name}.tar.xz" "$TMP_DIR/zig.tar.xz" \
            || die "failed to download ${name} from ziglang.org"
        [ "$(sha256sum "$TMP_DIR/zig.tar.xz" | cut -d' ' -f1)" = "$sha256" ] \
            || die "${name} does not match its checksum"
        tar -C "$TMP_DIR" -xJf "$TMP_DIR/zig.tar.xz" || die "failed to extract Zig"
        mkdir -p "$(dirname "$ZIG_CACHE")"
        mv "$TMP_DIR/$name" "$ZIG_CACHE"
    fi
    export PATH="$ZIG_CACHE:$PATH"
    ZIG_IS_PRIVATE=1
    ok "Zig $(zig version)"
}

need_opensc() {
    have pkcs11-tool || pkg_install opensc
    have pkcs11-tool || die "pkcs11-tool is missing; install OpenSC, then re-run"
    ok "OpenSC pkcs11-tool"
}

links_libcrypto() {
    printf '#include <openssl/evp.h>\nint main(void) { return EVP_MD_CTX_new() == 0; }\n' > "$TMP_DIR/check.c"
    zig cc "$TMP_DIR/check.c" -lcrypto -o "$TMP_DIR/check" >/dev/null 2>&1
}

need_libcrypto() {
    if ! links_libcrypto; then
        if   have apt-get; then pkg_install libssl-dev libc6-dev
        elif have dnf;     then pkg_install openssl-devel
        elif have pacman;  then pkg_install openssl
        elif have zypper;  then pkg_install libopenssl-devel
        else                    pkg_install openssl-dev; fi
        links_libcrypto || die "cannot link libcrypto; install the OpenSSL headers, then re-run"
    fi
    ok "OpenSSL libcrypto for RSA"
}

# ============================================================================
# Build + verify
# ============================================================================
build_module() {
    info "building the Cryptoki module (ReleaseSafe)"
    zig build --release=safe || die "the build failed"
    [ -e "$MODULE" ] || die "the build produced no $MODULE"
    ok "built $MODULE ($(du -hL "$MODULE" | cut -f1))"
}

run_tests() {
    info "running the ABI cross-check and the unit tests"
    zig build test --release=safe >/dev/null 2>&1 \
        || die "tests failed; run 'zig build test --summary all' for details"
    ok "all tests passed (ck.zig matches the OASIS v2.40 headers)"

    info "running the dlopen smoke test"
    zig build smoke --release=safe 2>&1 | grep "smoke: OK" >/dev/null \
        || die "smoke test failed; run 'zig build smoke' for details"
    ok "smoke test passed (the module loads and drives the ABI)"
}

verify_load() {
    ANGELAMOS_HSM_TOKEN="$TMP_DIR/token" ANGELAMOS_HSM_OBJECTS="$TMP_DIR/objects" \
        pkcs11-tool --module "$MODULE" -L >/dev/null 2>&1 \
        || die "pkcs11-tool could not load the module"
    ok "pkcs11-tool loaded the module and listed its slot"
}

# ============================================================================
# Main
# ============================================================================
ZIG_IS_PRIVATE=0

main() {
    banner
    [ "$(uname -s)" = Linux ] || die "the module is built for Linux"
    cd "$(dirname "${BASH_SOURCE[0]}")"
    TMP_DIR="$(mktemp -d)"

    need_zig
    need_opensc
    need_libcrypto
    build_module
    run_tests
    verify_load

    cat >&2 <<FOOTER

  ${GREEN}the module is ready.${RESET}

  ${DIM}list the slot:${RESET}      pkcs11-tool --module $PWD/$MODULE -L
  ${DIM}list mechanisms:${RESET}    pkcs11-tool --module $PWD/$MODULE -M
FOOTER
    if [ "$ZIG_IS_PRIVATE" -eq 1 ]; then
        printf '\n%s\n\n%s\n\n' "  ${DIM}to build it yourself, run this first:${RESET}" \
            "      export PATH=\"$ZIG_CACHE:\$PATH\"" >&2
    fi
    if have just; then
        printf '%s\n' "  ${DIM}trace every call:${RESET}   just spy -L" >&2
    fi
}

main </dev/null
