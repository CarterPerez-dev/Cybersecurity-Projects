#!/usr/bin/env bash
# ©AngelaMos | 2026
# install.sh
#
# Builds the PKCS#11 module in this folder, tests it, and loads it with
# OpenSC. Missing system packages are installed, and a Zig of the version the
# code is written for is downloaded if yours is another one or fails.

set -euo pipefail
# With CDPATH set, cd prints where it went, which would end up in a path below
unset CDPATH

# ============================================================================
# CONFIG
# ============================================================================
BINARY="hsm-emulator"
DOCS_URL="https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/advanced/${BINARY}"
ZIG_VERSION="0.17.1"
ZIG_SHA256_X86_64="3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a"
ZIG_SHA256_AARCH64="a1546d5646eb184437918d6635ca6b762a0e889eac09cef720ee7a1ed3fe7795"
MODULE="zig-out/lib/libhsm.so"

[ -n "${HOME:-}" ] || { unset HOME; export HOME=~; }
CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}"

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
NEW_BINARY=""
finish() {
    local status=$?
    trap '' HUP INT TERM # a second Ctrl-C would stop rm halfway
    if [ -n "$TMP_DIR" ]; then rm -rf "$TMP_DIR"; fi
    if [ -n "$NEW_BINARY" ]; then rm -f "$NEW_BINARY"; fi
    if [ "$status" -ne 0 ]; then printf '%s\n' "${RED}x install failed${RESET}" >&2; fi
}
trap finish EXIT
stopped() { trap '' HUP INT TERM; exit "$1"; }
trap 'stopped 129' HUP
trap 'stopped 130' INT
trap 'stopped 143' TERM

# Not in /tmp, which some systems keep in memory, too small for a build, and
# where others do not let a program run
make_tmp_dir() {
    # A run that was killed, or lost its power, could not remove its own
    find "$CACHE_DIR/" -maxdepth 1 -name "$BINARY-build.*" -mtime +1 -exec rm -rf {} + 2>/dev/null || true
    { mkdir -p "$CACHE_DIR" && TMP_DIR="$(mktemp -d "$CACHE_DIR/$BINARY-build.XXXXXX")"; } \
        || die "cannot write to $CACHE_DIR; give the folder back to your user or set XDG_CACHE_HOME"
    export TMPDIR="$TMP_DIR"
}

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
# Privilege + package-manager fan
# ============================================================================
SUDO=""
if [ "$(id -u)" -ne 0 ]; then
    if   have sudo; then SUDO="sudo"
    elif have doas; then SUDO="doas"; fi
fi

pkg_install() {
    info "installing $*"
    if   have apt-get; then $SUDO apt-get update -y || warn "apt update had errors; continuing"
                            $SUDO apt-get install -y --no-install-recommends "$@"
    elif have dnf;     then $SUDO dnf install -y "$@"
    elif have pacman;  then pacman_install "$@"
    elif have zypper;  then $SUDO zypper install -y "$@"
    elif have apk;     then $SUDO apk add "$@"
    else die "no known package manager. Install manually: $*"; fi
} >&2

# The mirrors of Arch only keep the newest packages, so old lists name files
# that are gone. New lists alone would leave a half updated system, and to
# update all of it is up to its user. Only a container has no lists at all.
pacman_install() {
    if ! compgen -G "/var/lib/pacman/sync/*.db" >/dev/null; then
        $SUDO pacman -Syu --needed --noconfirm "$@"
    elif ! $SUDO pacman -S --needed --noconfirm "$@"; then
        warn "if the package lists are too old, update your system first: ${SUDO:+$SUDO }pacman -Syu"
        return 1
    fi
}

download() {
    if   have curl; then curl -fsSL -w '' "$1" > "$2" || return 1
    elif have wget; then wget -qO "$2" "$1" || return 1
    else die "need curl or wget"; fi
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

Missing system packages are installed, with sudo or doas if you are not root.
Zig ${ZIG_VERSION} goes to ${CACHE_DIR}/zig-${ZIG_VERSION}
if yours is another version or fails. The module stays in this folder.
USAGE
}
while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help) usage; exit 0 ;;
        *) die "unknown option: $1 (try --help)" ;;
    esac
done
case "$CACHE_DIR" in /*) ;; *) CACHE_DIR="$PWD/$CACHE_DIR"; export XDG_CACHE_HOME="$CACHE_DIR" ;; esac
case "${ZIG_GLOBAL_CACHE_DIR:-/}" in /*) ;; *) export ZIG_GLOBAL_CACHE_DIR="$PWD/$ZIG_GLOBAL_CACHE_DIR" ;; esac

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

leave_the_folders_that_sudo_kept() {
    local folder
    if [ "$(id -u)" -ne 0 ] && [ -z "${SUDO_USER:-${DOAS_USER:-}}" ]; then return; fi
    for folder in "$@"; do
        is_ours "${!folder:-$HOME}" || unset "$folder"
    done
}
if [ -n "${SUDO_USER:-${DOAS_USER:-}}" ] && [ ! -O "$HOME" ]; then
    unset HOME
    export HOME=~
fi
leave_the_folders_that_sudo_kept XDG_CACHE_HOME ZIG_GLOBAL_CACHE_DIR ZIG_LOCAL_CACHE_DIR
CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}"
ZIG_CACHE="$CACHE_DIR/zig-${ZIG_VERSION}"

can_write_all_of() {
    local entry
    if [ -e "$1" ] && [ ! -O "$1" ] && [ ! -w "$1" ]; then return 1; fi
    if [ ! -d "$1" ]; then return; fi
    for entry in "$1"/* "$1"/.[!.]*; do
        [ -L "$entry" ] || [ ! -e "$entry" ] || can_write_all_of "$entry" || return 1
    done
}

need_our_folders() {
    local folder lost owner="" user theirs=""
    for folder in "$@"; do
        until [ -e "$folder" ]; do folder="$(dirname "$folder")"; done
        lost=""
        can_write_all_of "$folder/.git" || lost="$folder"
        until [ -O "$folder" ] || [ -w "$folder" ] || [ "$folder" = / ]; do
            lost="$folder"
            folder="$(dirname "$folder")"
        done
        case "$lost" in "$HOME"/*) ;; *) continue ;; esac
        if [ -L "$lost" ]; then continue; fi
        [ -O "$lost" ] || owner="$(owner_of "$lost")"
        lost="$(printf '%q' "$lost")"
        case "$theirs " in *" $lost "*) ;; *) theirs="$theirs $lost" ;; esac
    done
    if [ -z "$theirs" ]; then return; fi
    user="$(printf '%q' "$(id -un 2>/dev/null || true)")"
    die "parts of your home belong to ${owner:-somebody else}. Run this installer again after:  ${SUDO:-as root:} chown -R $user$theirs"
}

ask_for_parts_of() {
    local user
    user="$(printf '%q' "$(id -un 2>/dev/null || true)")"
    die "parts of $1 belong to somebody else. Run this installer again after:  ${SUDO:-as root:} chown -R $user $(printf '%q' "$1")"
}

sudo_of_the_caller() {
    local caller="${SUDO_USER:-}" tool=sudo
    if [ -z "$caller" ]; then caller="${DOAS_USER:-}" tool=doas; fi
    if [ "$(id -u)" -eq 0 ] && [ -n "$caller" ] && [ "$caller" != "$(id -un 2>/dev/null)" ]; then
        printf '%s\n' "$tool"
    fi
}

# ============================================================================
# Bootstrap
# ============================================================================
is_project() { grep -qs '\.name = \.hsm_emulator,' "$1/build.zig.zon"; }

clone_at_hand() {
    local folder
    for folder in "$(cd "$(dirname "${BASH_SOURCE[0]:-.}")" && pwd)" "$PWD"; do
        if is_project "$folder"; then printf '%s\n' "$folder"; return; fi
    done
    return 1
}

need_our_project() {
    local tool owner project="" refusal
    tool="$(sudo_of_the_caller)"
    if [ -n "$tool" ] && [ ! -O . ]; then
        die "run this as ${SUDO_USER:-$DOAS_USER}, without $tool; it asks for the rights of root where it needs them"
    fi
    { [ -w . ] && can_write_all_of .zig-cache && can_write_all_of zig-out; } || project="$(pwd -P)"
    owner="$(owner_of .)"
    if [ -n "$project" ] && [ ! -O . ] && [ "$owner" != root ]; then
        die "this clone belongs to ${owner:-somebody else}; run the installer in one of your own"
    fi
    refusal="$(RED="" RESET="" need_our_folders "$CACHE_DIR" "${ZIG_GLOBAL_CACHE_DIR:-$CACHE_DIR/zig}" 2>&1)" \
        || die "${refusal#  x }${project:+ $(printf '%q' "$project")}"
    [ -z "$project" ] || ask_for_parts_of "$project"
}

# ============================================================================
# Dependencies
# ============================================================================
fetch_zig() {
    local machine sha256 name
    case "$(uname -m)" in
        x86_64|amd64)  machine="x86_64";  sha256="$ZIG_SHA256_X86_64" ;;
        aarch64|arm64) machine="aarch64"; sha256="$ZIG_SHA256_AARCH64" ;;
        *) die "unsupported arch: $(uname -m)" ;;
    esac
    name="zig-${machine}-linux-${ZIG_VERSION}"
    if [ ! -x "$ZIG_CACHE/zig" ]; then
        can_write_all_of "$ZIG_CACHE" || ask_for_parts_of "$ZIG_CACHE"
        have tar || pkg_install tar || true
        if ! have xz; then
            if have apt-get; then pkg_install xz-utils; else pkg_install xz; fi || true
        fi
        { have tar && have xz; } || die "could not install tar and xz; install them then re-run"
        have curl || have wget || pkg_install curl ca-certificates || true
        info "downloading Zig ${ZIG_VERSION}"
        download "https://ziglang.org/download/${ZIG_VERSION}/${name}.tar.xz" "$TMP_DIR/zig.tar.xz" \
            || die "failed to download ${name} from ziglang.org"
        [ "$(sha256sum "$TMP_DIR/zig.tar.xz" | cut -d' ' -f1)" = "$sha256" ] \
            || die "${name} does not match its checksum"
        tar -C "$TMP_DIR" -xJf "$TMP_DIR/zig.tar.xz" || die "failed to extract Zig"
        rm -rf "$ZIG_CACHE"
        mv "$TMP_DIR/$name" "$ZIG_CACHE"
    fi
    unset ZIG_LIB_DIR ZIG_LIBC
    export PATH="$ZIG_CACHE:$PATH"
    ZIG_IS_PRIVATE=1
    ok "Zig $(zig version)"
}

zig_compiles_c() {
    printf 'int main(void) { return 0; }\n' > "$TMP_DIR/empty.c"
    zig cc "$TMP_DIR/empty.c" -o "$TMP_DIR/empty"
}

need_zig() {
    local current=""
    if have zig; then current="$(zig version 2>/dev/null)" || current=""; fi
    if [ "$current" = "$ZIG_VERSION" ]; then
        ok "Zig $current"
    else
        if [ -n "$current" ]; then
            warn "zig $current is not the $ZIG_VERSION this code is written for"
        fi
        fetch_zig
    fi
    with_a_zig_that_works quietly zig_compiles_c \
        || die "Zig $ZIG_VERSION cannot compile a C program here"
}

need_zig_cache() {
    local cache="${ZIG_GLOBAL_CACHE_DIR:-$CACHE_DIR/zig}"
    can_write_all_of "$cache" || ask_for_parts_of "$cache"
}

with_a_zig_that_works() {
    if "$@"; then return; fi
    need_zig_cache
    [ "$ZIG_IS_PRIVATE" -eq 0 ] || return 1
    warn "that failed with your Zig; trying again with a private $ZIG_VERSION"
    if [ -n "${ZIG_LIB_DIR:-}${ZIG_LIBC:-}${ZIG_GLOBAL_CACHE_DIR:-}${ZIG_LOCAL_CACHE_DIR:-}" ]; then
        WITHOUT_SETTINGS="unset ZIG_LIB_DIR ZIG_LIBC ZIG_GLOBAL_CACHE_DIR ZIG_LOCAL_CACHE_DIR; "
    fi
    unset ZIG_GLOBAL_CACHE_DIR ZIG_LOCAL_CACHE_DIR
    fetch_zig
    "$@"
}

need_opensc() {
    have pkcs11-tool || pkg_install opensc || true
    have pkcs11-tool || ! have apk \
        || die "could not install opensc. If apk does not know it, switch on the community repository of Alpine:  ${SUDO:+$SUDO }setup-apkrepos -o"
    have pkcs11-tool || die "pkcs11-tool is missing; install OpenSC, then re-run"
    ok "OpenSC pkcs11-tool"
}

links_libcrypto() {
    printf '#include <openssl/param_build.h>\nint main(void) { return OSSL_PARAM_BLD_new() == 0; }\n' > "$TMP_DIR/check.c"
    zig cc "$TMP_DIR/check.c" -lcrypto -o "$TMP_DIR/check" > "$TMP_DIR/log" 2>&1
}

need_libcrypto() {
    if ! links_libcrypto; then
        if   have apt-get; then pkg_install libssl-dev libc6-dev
        elif have dnf;     then pkg_install openssl-devel
        elif have pacman;  then pkg_install openssl
        elif have zypper;  then pkg_install libopenssl-devel
        else                    pkg_install openssl-dev; fi || true
        links_libcrypto || { cat "$TMP_DIR/log" >&2; need_zig_cache; die "cannot link OpenSSL 3 or newer, which the RSA code needs; install it with its headers, then re-run"; }
    fi
    ok "OpenSSL libcrypto for RSA"
}

# ============================================================================
# Build + verify
# ============================================================================
build_module() {
    info "building the Cryptoki module (ReleaseSafe)"
    with_a_zig_that_works zig build --release=safe >&2 || die "the build failed"
    [ -e "$MODULE" ] || die "the build produced no $MODULE"
    ok "built $MODULE ($(du -hL "$MODULE" | cut -f1))"
}

quietly() {
    "$@" > "$TMP_DIR/log" 2>&1 || { cat "$TMP_DIR/log" >&2; return 1; }
}

run_tests() {
    info "running the ABI cross-check and the unit tests"
    quietly zig build test --release=safe || die "the tests failed"
    ok "all tests passed (ck.zig matches the OASIS v2.40 headers)"

    info "running the dlopen smoke test"
    quietly zig build smoke --release=safe || die "the smoke test failed"
    ok "smoke test passed (the module loads and drives the ABI)"
}

verify_load() {
    ANGELAMOS_HSM_TOKEN="$TMP_DIR/token" ANGELAMOS_HSM_OBJECTS="$TMP_DIR/objects" \
        quietly pkcs11-tool --module "$MODULE" -L || die "pkcs11-tool could not load the module"
    ok "pkcs11-tool loaded the module and listed its slot"
}

# ============================================================================
# Main
# ============================================================================
ZIG_IS_PRIVATE=0
WITHOUT_SETTINGS=""

main() {
    local project
    banner
    [ "$(uname -s)" = Linux ] || die "the module is built for Linux"
    project="$(clone_at_hand)" \
        || die "run this script in the folder ${BINARY} of a clone; it sets up that folder. See ${DOCS_URL}"
    cd "$project"
    need_our_project
    make_tmp_dir

    need_zig
    need_opensc
    need_libcrypto
    build_module
    run_tests
    verify_load

    local module with_zig=""
    module="$(printf '%q' "$PWD/$MODULE")"
    cat >&2 <<FOOTER

  ${GREEN}the module is ready.${RESET}

  ${DIM}list the slot:${RESET}      pkcs11-tool --module $module -L
  ${DIM}list mechanisms:${RESET}    pkcs11-tool --module $module -M
FOOTER
    if [ -n "$(sudo_of_the_caller)" ]; then return; fi
    if [ "$ZIG_IS_PRIVATE" -eq 1 ]; then
        with_zig="${WITHOUT_SETTINGS}PATH=\"$ZIG_CACHE:\$PATH\" "
        printf '\n%s\n\n%s\n\n' "  ${DIM}to build it yourself, run this first:${RESET}" \
            "      ${WITHOUT_SETTINGS}export PATH=\"$ZIG_CACHE:\$PATH\"" >&2
    fi
    # An old just, such as the 1.21 of Ubuntu 24.04, cannot read every justfile.
    if just --list >/dev/null 2>&1; then
        printf '%s\n' "  ${DIM}trace every call:${RESET}   cd $(printf '%q' "$PWD") && ${with_zig}just spy -L" >&2
    fi
}

main </dev/null
