#!/usr/bin/env bash
# ©AngelaMos | 2026
# install.sh
#
# One-shot installer for cre (Credential Rotation Enforcer). Goes from a fresh
# machine to `cre` on your PATH, whether run from a clone or piped from the web:
#
#   curl -fsSL https://angelamos.com/cre/install.sh | bash

set -euo pipefail

# ============================================================================
# Config
# ============================================================================
REPO_OWNER="CarterPerez-dev"
REPO_NAME="Cybersecurity-Projects"
SUBDIR="PROJECTS/intermediate/credential-rotation-enforcer"
BINARY="cre"
REPO_URL="https://github.com/${REPO_OWNER}/${REPO_NAME}.git"
DEFAULT_BRANCH="main"
MIN_CRYSTAL="1.20.0"
CRYSTAL_VERSION="1.22.3"
CRYSTAL_DOWNLOADS="https://github.com/crystal-lang/crystal/releases/download/${CRYSTAL_VERSION}"

START_PATH="$PATH"
INSTALL_DIR="${CRE_INSTALL_DIR:-$HOME/.local/bin}"

# ============================================================================
# Colors (gated so `| bash`, logs, and CI stay clean)
# ============================================================================
if [ -t 2 ] && [ -z "${NO_COLOR:-}" ]; then
    BOLD=$'\033[1m'; DIM=$'\033[2m'; RED=$'\033[31m'; GREEN=$'\033[32m'
    YELLOW=$'\033[33m'; CYAN=$'\033[36m'; RESET=$'\033[0m'
else
    BOLD=""; DIM=""; RED=""; GREEN=""; YELLOW=""; CYAN=""; RESET=""
fi

info() { printf '%s\n' "  ${CYAN}+${RESET} $*" >&2; }
ok()   { printf '%s\n' "  ${GREEN}+${RESET} $*" >&2; }
warn() { printf '%s\n' "  ${YELLOW}!${RESET} $*" >&2; }
die()  { printf '%s\n' "  ${RED}x $*${RESET}" >&2; exit 1; }
header(){ printf '\n%s\n\n' "${BOLD}${CYAN}--- $* ---${RESET}" >&2; }
have() { command -v "$1" >/dev/null 2>&1; }

TMP_DIR=""
finish() {
    local status=$?
    if [ -n "$TMP_DIR" ]; then rm -rf "$TMP_DIR"; fi
    if [ "$status" -ne 0 ]; then printf '%s\n' "${RED}x install failed${RESET}" >&2; fi
}
trap finish EXIT

banner() {
    printf '%s' "${CYAN}${BOLD}" >&2
    cat >&2 <<'ART'

   ___ _ __ ___
  / __| '__/ _ \
 | (__| | |  __/
  \___|_|  \___|
ART
    printf '%s\n' "${RESET}" >&2
    printf '%s\n' "  ${DIM}Credential Rotation Enforcer: policy enforcement across vaults and secret managers${RESET}" >&2
}

# ============================================================================
# Privilege + package-manager fan
# ============================================================================
SUDO=""
if [ "$(id -u)" -ne 0 ]; then
    if have sudo; then SUDO="sudo"; fi
fi

# Writes to stderr only: resolve_project calls it, and its stdout is taken for a path.
pkg_install() {
    if   have apt-get; then $SUDO apt-get update -y >/dev/null 2>&1 || warn "apt update had errors (often unrelated repos); continuing"
                            $SUDO apt-get install -y --no-install-recommends "$@"
    elif have dnf;     then $SUDO dnf install -y "$@"
    elif have pacman;  then $SUDO pacman -S --needed --noconfirm "$@"
    elif have zypper;  then $SUDO zypper install -y "$@"
    elif have apk;     then $SUDO apk add "$@"
    elif have brew;    then brew install "$@"
    else return 1; fi
} >&2

download() {
    if   have curl; then curl -fsSL "$1" -o "$2" || return 1
    elif have wget; then wget -qO "$2" "$1" || return 1
    else die "need curl or wget"; fi
}

# ============================================================================
# Args
# ============================================================================
usage() {
    cat >&2 <<USAGE
install.sh: install cre

  ./scripts/install.sh [options]
  curl -fsSL https://angelamos.com/${BINARY}/install.sh | bash

options:
  --prefix DIR    install directory (default: ${INSTALL_DIR})
  -h, --help      this help
USAGE
}
while [ $# -gt 0 ]; do
    case "$1" in
        --prefix) INSTALL_DIR="${2:?--prefix needs a directory}"; shift 2 ;;
        --prefix=*) INSTALL_DIR="${1#*=}"; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown option: $1 (try --help)" ;;
    esac
done
case "$INSTALL_DIR" in /*) ;; *) INSTALL_DIR="$PWD/$INSTALL_DIR" ;; esac

# ============================================================================
# OS / arch
# ============================================================================
OS="$(uname -s)"; ARCH="$(uname -m)"
case "$OS" in
    Linux) OS="linux" ;;
    Darwin) OS="darwin" ;;
    MINGW*|MSYS*|CYGWIN*) die "Windows is not supported. Use WSL2." ;;
    *) die "unsupported OS: $OS" ;;
esac
case "$ARCH" in
    x86_64|amd64)
        CRYSTAL_ARCHIVE="crystal-${CRYSTAL_VERSION}-1-linux-x86_64-bundled.tar.gz"
        CRYSTAL_SHA256="140302ecb6316b6202895caf3a4764810a0d60b0ca2d81c8156891171dc2ff60" ;;
    aarch64|arm64)
        CRYSTAL_ARCHIVE="crystal-${CRYSTAL_VERSION}-1-linux-aarch64-bundled.tar.gz"
        CRYSTAL_SHA256="cb6656dd631517e376a068c4567d59c07a88dc3b41e42d2e03e7c20be290e112" ;;
    *) die "unsupported architecture: $ARCH" ;;
esac

# ============================================================================
# Bootstrap: locate the project (run from root, from scripts/, or cloned)
# ============================================================================
resolve_project() {
    if [ -f "./shard.yml" ] && [ -f "./src/cre.cr" ]; then pwd; return; fi
    local self="${BASH_SOURCE[0]:-}" d
    if [ -n "$self" ]; then
        d="$(cd "$(dirname "$self")" && pwd)"
        [ -f "$d/shard.yml" ] && { printf '%s\n' "$d"; return; }
        [ -f "$d/../shard.yml" ] && { (cd "$d/.." && pwd); return; }
    fi
    have git || { warn "git not found, installing it"; pkg_install git || die "could not install git; install it then re-run"; }
    have git || die "git is required to bootstrap cre"
    local cache="${XDG_CACHE_HOME:-$HOME/.cache}/cre-src"
    if [ -d "$cache/.git" ]; then
        info "updating cached clone at $cache"
        git -C "$cache" pull --ff-only --quiet 2>/dev/null || warn "pull failed; using existing clone"
    else
        info "cloning ${REPO_NAME}"
        git clone --depth 1 --branch "$DEFAULT_BRANCH" --filter=blob:none --quiet "$REPO_URL" "$cache" \
            || die "clone failed from ${REPO_URL}"
    fi
    printf '%s\n' "$cache/$SUBDIR"
}

# ============================================================================
# Crystal toolchain
# ============================================================================
crystal_version() {
    crystal --version 2>/dev/null | sed -nE 's/^Crystal ([0-9]+\.[0-9]+\.[0-9]+).*/\1/p'
}

at_least() {
    [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n 1)" = "$1" ]
}

fetch_crystal() {
    if [ "$OS" = darwin ]; then
        info "installing Crystal"
        pkg_install crystal || die "could not install Crystal; see https://crystal-lang.org/install/"
        return
    fi
    info "downloading Crystal ${CRYSTAL_VERSION} for this build only"
    download "${CRYSTAL_DOWNLOADS}/${CRYSTAL_ARCHIVE}" "$TMP_DIR/crystal.tar.gz" \
        || die "failed to download ${CRYSTAL_ARCHIVE} from github.com/crystal-lang/crystal"
    [ "$(sha256sum "$TMP_DIR/crystal.tar.gz" | cut -d' ' -f1)" = "$CRYSTAL_SHA256" ] \
        || die "${CRYSTAL_ARCHIVE} does not match its checksum"
    tar -C "$TMP_DIR" -xzf "$TMP_DIR/crystal.tar.gz" || die "failed to unpack Crystal"
    export PATH="$TMP_DIR/crystal-${CRYSTAL_VERSION}-1/bin:$PATH"
    # The archive brings libraries that only link against glibc, so Alpine has
    # to use its own
    if have apk; then export CRYSTAL_LIBRARY_PATH="/usr/lib"; fi
}

need_crystal() {
    local current=""
    if have crystal && have shards; then
        current="$(crystal_version)" || current=""
        if [ -n "$current" ] && at_least "$MIN_CRYSTAL" "$current"; then ok "Crystal $current"; return; fi
        warn "$(command -v crystal) is not Crystal ${MIN_CRYSTAL} or newer and cannot build this"
    fi
    fetch_crystal
    hash -r
    current="$(crystal_version)" || current=""
    if [ -z "$current" ] || ! have shards; then die "Crystal does not run on this machine"; fi
    ok "Crystal $current"
}

# ============================================================================
# C compiler and libraries that cre is linked with
# ============================================================================
# Crystal learns from pkg-config which OpenSSL this is. Without an answer it
# calls functions that OpenSSL 3 no longer has.
links_libraries() {
    local libraries=(-lsqlite3 -lssl -lcrypto -lz -lgmp)
    if have apk; then libraries+=(-lgc -lpcre2-8); fi
    if ! pkg-config --exists libssl libcrypto 2>/dev/null; then return 1; fi
    printf 'int main(void) { return 0; }\n' \
        | cc -x c - -o "$TMP_DIR/check" "${libraries[@]}" 2>/dev/null
}

need_libraries() {
    if links_libraries; then return; fi
    info "installing a C compiler, pkg-config, SQLite, OpenSSL, zlib, and GMP"
    if   have apt-get; then pkg_install gcc libc6-dev pkg-config libsqlite3-dev libssl-dev zlib1g-dev libgmp-dev
    elif have dnf;     then pkg_install gcc pkgconf-pkg-config sqlite-devel openssl-devel zlib-devel gmp-devel
    elif have pacman;  then pkg_install gcc pkgconf sqlite openssl zlib gmp
    elif have zypper;  then pkg_install gcc pkgconf-pkg-config sqlite3-devel libopenssl-devel zlib-devel gmp-devel
    elif have apk;     then pkg_install gcc musl-dev pkgconf sqlite-dev openssl-dev zlib-dev gmp-dev gc-dev pcre2-dev
    elif have brew;    then pkg_install sqlite; return
    else die "no known package manager; install a C compiler, pkg-config, and the headers of SQLite, OpenSSL, zlib, and GMP, then re-run"; fi
    links_libraries || die "cannot link SQLite, OpenSSL, zlib, and GMP; install their headers and pkg-config, then re-run"
}

# ============================================================================
# Build + install onto PATH
# ============================================================================
build_and_install() {
    header "Building cre (release)"
    have git || { info "installing git, which shards fetches the dependencies with"; pkg_install git ca-certificates; }
    info "resolving shard dependencies"
    shards install --production >&2
    info "compiling the release binary"
    shards build --production cre --release --no-debug >&2
    [ -x bin/cre ] || die "build produced no bin/cre"
    strip -s bin/cre 2>/dev/null || true
    { mkdir -p "$INSTALL_DIR" && install -m 0755 bin/cre "$INSTALL_DIR/cre"; } \
        || die "cannot write to $INSTALL_DIR; choose another directory with --prefix"
    ok "installed cre -> ${INSTALL_DIR}/cre ($(du -h "$INSTALL_DIR/cre" | cut -f1))"
}

# How the user gets a shell that has read the files changed below
NEW_SHELL="open a new one"

add_to_path_in() {
    local line="export PATH=\"$INSTALL_DIR:\$PATH\""
    if grep -qxF "$line" "$1" 2>/dev/null; then return; fi
    if printf '\n%s\n' "$line" 2>/dev/null >> "$1"; then
        ok "added $INSTALL_DIR to PATH in $1"
    else
        warn "cannot write to $1. Add this line to it yourself:  $line"
    fi
}

wire_path() {
    case ":$START_PATH:" in *":$INSTALL_DIR:"*) ok "$INSTALL_DIR already on PATH"; return ;; esac
    local login
    case "$(basename "${SHELL:-bash}")" in
        zsh)  add_to_path_in "$HOME/.zshrc" ;;
        fish) mkdir -p "$HOME/.config/fish/conf.d"
              echo "fish_add_path \"$INSTALL_DIR\"" > "$HOME/.config/fish/conf.d/cre.fish"
              ok "added $INSTALL_DIR to PATH (fish)" ;;
        bash) # A terminal on Linux starts a bash that reads .bashrc and nothing
              # else. One on macOS and a login over ssh read the first of the
              # others, which often reads .bashrc in turn. Creating .bash_profile
              # would switch off the user's .bash_login or .profile.
              add_to_path_in "$HOME/.bashrc"
              for login in "$HOME/.bash_profile" "$HOME/.bash_login" "$HOME/.profile"; do
                  [ -f "$login" ] && break
              done
              grep -qs '^[^#]*bashrc' "$login" || add_to_path_in "$login" ;;
        *)    # What other shells read in a new terminal is up to each of them.
              # All of them read this at a login.
              add_to_path_in "$HOME/.profile"
              NEW_SHELL="log in again" ;;
    esac
}

path_hint() {
    local found
    found="$(PATH="$START_PATH" command -v "$BINARY" || true)"
    if [ -z "$found" ]; then
        warn "this terminal does not find $BINARY yet; ${NEW_SHELL}, or run:"
        printf '\n%s\n\n' "      export PATH=\"$INSTALL_DIR:\$PATH\"" >&2
    elif ! [ "$found" -ef "$INSTALL_DIR/$BINARY" ]; then
        warn "$found comes first on your PATH, so typing $BINARY still runs that one"
    fi
}

# ============================================================================
# Main
# ============================================================================
main() {
    banner
    have "$BINARY" && info "existing install at $(command -v "$BINARY"), updating"

    local project version
    project="$(resolve_project)"
    cd "$project"
    TMP_DIR="$(mktemp -d)"
    need_crystal
    need_libraries
    build_and_install

    header "Verify"
    version="$("$INSTALL_DIR/$BINARY" version)" || die "$INSTALL_DIR/$BINARY does not run on this machine"
    ok "$BINARY $version"
    wire_path

    printf '\n%s\n\n' "  ${GREEN}${BOLD}cre is ready.${RESET}" >&2
    path_hint
    cat >&2 <<FOOTER
  ${DIM}zero-deps demo:${RESET}      ${CYAN}${BINARY} demo${RESET}
  ${DIM}every command:${RESET}       ${CYAN}${BINARY} --help${RESET}
  ${DIM}your own policies:${RESET}   put them in $project/policies
                       and run this installer again, they are compiled in
FOOTER
    if (PATH="$START_PATH"; have just && have crystal && have shards); then
        printf '%s\n' "  ${DIM}dev commands:${RESET}        ${CYAN}just${RESET} in $project" >&2
    fi
    printf '\n%s\n' "  ${DIM}docs: https://github.com/${REPO_OWNER}/${REPO_NAME}/tree/${DEFAULT_BRANCH}/${SUBDIR}${RESET}" >&2
}

# In 'curl ... | bash' this script is stdin, and a program that reads stdin would swallow the lines
# that bash has not read yet. That is why everything runs in a function: bash has read all of it by
# then. stdin is closed, because nobody could answer a question there.
main </dev/null
