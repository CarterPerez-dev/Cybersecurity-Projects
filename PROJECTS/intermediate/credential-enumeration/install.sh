#!/usr/bin/env bash
# ©AngelaMos | 2026
# install.sh
#
# One-shot installer for credenum. Takes a fresh machine to `credenum` runnable
# by its bare name, whether run from a clone or piped from a domain via curl.
# Nim is only needed for the build. If it is missing or too old, a verified copy
# is used from a temporary directory and removed again.

set -euo pipefail

# ============================================================================
# CONFIG
# ============================================================================
REPO_OWNER="CarterPerez-dev"
REPO_NAME="Cybersecurity-Projects"
PROJECT_SUBDIR="PROJECTS/intermediate/credential-enumeration"
BINARY="credenum"
TAGLINE="Post-access credential exposure detection for Linux"
REPO_URL="https://github.com/${REPO_OWNER}/${REPO_NAME}.git"
DEFAULT_BRANCH="main"
INSTALL_DIR="${CREDENUM_INSTALL_DIR:-$HOME/.credenum/bin}"
START_PATH="$PATH"
NIM_MIN="2.2"
NIM_VERSION="2.4.4"
NIM_SHA256_X64="8b6b8f7c633d2dd90051dbf22ab3b7cbac24a59d33dcf9a6426dceac2ac4ecd2"
NIM_SHA256_ARM64="b951de829180147c75f53cc253b0e10129a538d986de26d11096412612df879b"

# ============================================================================
# Colors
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
    printf '\n%s\n' "${BOLD}${RED}   ▄▀▀ █▀▄ ██▀ █▀▄ ██▀ █▄ █ █ █ █▄▄▀▄${RESET}" >&2
    printf '%s\n\n' "${BOLD}${CYAN}   ▀▄▄ █▀▄ █▄▄ █▄▀ █▄▄ █ ▀█ ▀▄█ █  ▀▄${RESET}" >&2
    printf '%s\n\n' "  ${DIM}${TAGLINE}${RESET}" >&2
}

# ============================================================================
# Privilege + package-manager fan
# ============================================================================
SUDO=""
if [ "$(id -u)" -ne 0 ] && have sudo; then
    SUDO="sudo"
fi

pkg_install() {
    if   have apt-get; then $SUDO apt-get update -y || warn "apt update had errors; continuing"
                            $SUDO apt-get install -y --no-install-recommends "$@"
    elif have dnf;     then $SUDO dnf install -y "$@"
    elif have pacman;  then $SUDO pacman -S --needed --noconfirm "$@"
    elif have zypper;  then $SUDO zypper install -y "$@"
    elif have apk;     then $SUDO apk add "$@"
    elif have brew;    then brew install "$@"
    else die "no known package manager. Install manually: $*"; fi
}

download() {
    if   have curl; then curl -fsSL "$1" -o "$2" || return 1
    elif have wget; then wget -qO "$2" "$1" || return 1
    else die "need curl or wget"; fi
}

sha256_of() {
    if have sha256sum; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1
}

at_least() {
    [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n1)" = "$1" ]
}

# ============================================================================
# Args
# ============================================================================
usage() {
    cat >&2 <<USAGE
install.sh: install ${BINARY}

  ./install.sh [options]
  curl -fsSL https://angelamos.com/${BINARY}/install.sh | bash

options:
  --prefix DIR   install dir (default: ${INSTALL_DIR})
  -h, --help     this help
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
    MINGW*|MSYS*|CYGWIN*) die "Windows is not supported. This tool targets Linux credential stores." ;;
    *) die "unsupported OS: $OS" ;;
esac
case "$ARCH" in
    x86_64|amd64) ARCH="x64"; NIM_SHA256="$NIM_SHA256_X64" ;;
    aarch64|arm64) ARCH="arm64"; NIM_SHA256="$NIM_SHA256_ARM64" ;;
    *) die "unsupported arch: $ARCH" ;;
esac

# ============================================================================
# Bootstrap
# ============================================================================
clone_repo() {
    if git clone --depth 1 --filter=blob:none --sparse --branch "$DEFAULT_BRANCH" --quiet "$REPO_URL" "$1" \
        && git -C "$1" sparse-checkout set "$PROJECT_SUBDIR" >&2; then
        return
    fi
    rm -rf "$1"
    git clone --depth 1 --branch "$DEFAULT_BRANCH" --quiet "$REPO_URL" "$1"
}

resolve_repo() {
    local here
    here="$(dirname "${BASH_SOURCE[0]:-.}")"
    if [ -f "$here/${BINARY}.nimble" ]; then (cd "$here" && pwd); return; fi
    if [ -f "./${BINARY}.nimble" ]; then pwd; return; fi

    have git || { warn "git missing, installing it"; pkg_install git >&2; }
    have git || die "could not install git; install it then re-run"
    local cache="${XDG_CACHE_HOME:-$HOME/.cache}/${BINARY}-src"
    if [ -d "$cache/.git" ]; then
        info "updating cached clone at $cache"
        git -C "$cache" pull --ff-only --quiet 2>/dev/null || warn "pull failed; using existing clone"
    else
        info "cloning ${REPO_URL} (only ${PROJECT_SUBDIR})"
        clone_repo "$cache" || die "clone failed from ${REPO_URL}"
    fi
    printf '%s\n' "$cache/$PROJECT_SUBDIR"
}

# ============================================================================
# Toolchain (a C compiler and Nim) + build from source
# ============================================================================
compiles_c() {
    printf '#include <stdio.h>\nint main(void) { return 0; }\n' \
        | "$1" -x c - -o "$TMP_DIR/check" 2>/dev/null
}

need_c_compiler() {
    if [ "$OS" = darwin ]; then
        compiles_c clang || die "no C compiler; run 'xcode-select --install', then re-run"
        return
    fi
    if compiles_c gcc; then return; fi
    info "installing gcc, because Nim builds through C"
    if   have apt-get; then pkg_install gcc libc6-dev
    elif have apk;     then pkg_install gcc musl-dev
    else                    pkg_install gcc; fi
    compiles_c gcc || die "gcc cannot build a C program; install it with the C headers, then re-run"
}

nim_version() {
    nim --version 2>/dev/null | sed -nE 's/^Nim Compiler Version ([0-9]+\.[0-9]+\.[0-9]+).*/\1/p'
}

fetch_nim() {
    # nim-lang.org offers no macOS build, and its Linux build does not run on musl
    if [ "$OS" = darwin ] || have apk; then
        pkg_install nim
        return
    fi
    local root="nim-${NIM_VERSION}"
    local archive="${root}-linux_${ARCH}.tar.xz"
    if ! have xz; then
        if have apt-get; then pkg_install xz-utils; else pkg_install xz; fi
    fi
    info "downloading Nim ${NIM_VERSION} for this build only"
    download "https://nim-lang.org/download/${archive}" "$TMP_DIR/nim.tar.xz" \
        || die "failed to download ${archive} from nim-lang.org"
    [ "$(sha256_of "$TMP_DIR/nim.tar.xz")" = "$NIM_SHA256" ] \
        || die "${archive} does not match its checksum"
    tar -C "$TMP_DIR" -xJf "$TMP_DIR/nim.tar.xz" "$root/bin/nim" "$root/config" "$root/lib" \
        || die "failed to extract Nim"
    export PATH="$TMP_DIR/$root/bin:$PATH"
}

need_nim() {
    local current=""
    if have nim; then
        current="$(nim_version)" || current=""
        if [ -z "$current" ]; then
            warn "$(command -v nim) does not work: $(nim --version 2>&1 | head -n1)"
        elif at_least "$NIM_MIN" "$current"; then
            ok "nim $current"
            return
        else
            warn "nim $current is older than ${NIM_MIN} and cannot build this"
        fi
    fi
    fetch_nim
    hash -r
    current="$(nim_version)" || current=""
    if [ -z "$current" ] || ! at_least "$NIM_MIN" "$current"; then
        die "Nim ${NIM_MIN} or newer is needed (found ${current:-none})"
    fi
    ok "nim $current"
}

build_from_source() {
    local flags=(-d:release --opt:size --hints:off --warnings:off)
    if have musl-gcc; then
        info "using musl-gcc for a static binary"
        flags+=(-d:musl)
    fi
    info "building ${BINARY}"
    nim c "${flags[@]}" --nimcache:"$TMP_DIR/nimcache" -o:"$TMP_DIR/$BINARY" src/harvester.nim >&2 \
        || die "the build failed"
    strip -s "$TMP_DIR/$BINARY" 2>/dev/null || true
    { mkdir -p "$INSTALL_DIR" && install -m 0755 "$TMP_DIR/$BINARY" "$INSTALL_DIR/$BINARY"; } \
        || die "cannot write to $INSTALL_DIR; choose another directory with --prefix"
    ok "installed ${INSTALL_DIR}/${BINARY} ($(du -h "$INSTALL_DIR/$BINARY" | cut -f1))"
}

# ============================================================================
# PATH wiring
# ============================================================================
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
              echo "fish_add_path \"$INSTALL_DIR\"" > "$HOME/.config/fish/conf.d/${BINARY}.fish"
              ok "added to fish conf.d" ;;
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
    export PATH="$INSTALL_DIR:$PATH"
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
    if have "$BINARY"; then
        info "existing install at $(command -v "$BINARY"), updating"
    fi

    local repo version
    repo="$(resolve_repo)"
    cd "$repo"
    TMP_DIR="$(mktemp -d)"
    need_c_compiler
    need_nim
    build_from_source
    wire_path

    header "Verify"
    version="$("$INSTALL_DIR/$BINARY" --version)" || die "${BINARY} does not start"
    ok "$version -> $INSTALL_DIR/$BINARY"

    printf '\n%s\n\n' "  ${GREEN}${BOLD}${BINARY} is ready.${RESET}" >&2
    path_hint
    if have just && [ -f "${repo}/Justfile" ]; then
        printf '%s\n' "  ${DIM}dev commands:${RESET}  just" >&2
    fi
    cat >&2 <<FOOTER
  ${DIM}quick start:${RESET}
    ${CYAN}${BINARY}${RESET}                     scan the current user
    ${CYAN}${BINARY} --dry-run${RESET}           list the paths a scan looks at
    ${CYAN}${BINARY} --modules ssh,git${RESET}   only some of the modules
    ${CYAN}${BINARY} --format json${RESET}       JSON output

  ${DIM}docs: https://github.com/${REPO_OWNER}/${REPO_NAME}/tree/${DEFAULT_BRANCH}/${PROJECT_SUBDIR}${RESET}
FOOTER
}

main "$@" </dev/null
