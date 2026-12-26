#!/usr/bin/env bash
# ©AngelaMos | 2026
# install.sh
#
# One-shot installer for fwrule. Takes a fresh machine to `fwrule` runnable by
# its bare name, whether run from a clone or piped from a domain via curl. It
# brings its own V compiler if yours is missing or too old.

set -euo pipefail

# ============================================================================
# CONFIG
# ============================================================================
REPO_OWNER="CarterPerez-dev"
REPO_NAME="Cybersecurity-Projects"
PROJECT_SUBDIR="PROJECTS/beginner/firewall-rule-engine"
BINARY="fwrule"
TAGLINE="Firewall Rule Engine for iptables and nftables"
REPO_URL="https://github.com/${REPO_OWNER}/${REPO_NAME}.git"
DEFAULT_BRANCH="main"
INSTALL_DIR="${FWRULE_INSTALL_DIR:-$HOME/.local/bin}"
START_PATH="$PATH"
V_VERSION="0.5.1"
V_HOME="${XDG_DATA_HOME:-$HOME/.local/share}/vlang-${V_VERSION}"
V_DOWNLOADS="https://github.com/vlang/v/releases/download/${V_VERSION}"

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
    printf '%s' "${CYAN}${BOLD}" >&2
    cat >&2 <<'ART'

  ┌─────────────────────────────────────────┐
  │  FWRULE Installer                       │
  │  Firewall Rule Engine for iptables/nft  │
  └─────────────────────────────────────────┘
ART
    printf '%s\n' "${RESET}" >&2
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
install.sh: install ${BINARY}, the ${TAGLINE}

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
case "$(uname -s)-$(uname -m)" in
    Linux-x86_64)
        V_ARCHIVE="v_linux.zip"
        V_SHA256="0c35c79343b308e0415619d8e6d8da340c6a24c18331123553cc686ffb18abf4" ;;
    Linux-aarch64|Linux-arm64)
        V_ARCHIVE="v_linux_arm64.zip"
        V_SHA256="3e1c290faffbe98b54337301d1f65045cd0f1618a7bf20fd4b4c820de52e1951" ;;
    Darwin-x86_64)
        V_ARCHIVE="v_macos_x86_64.zip"
        V_SHA256="04918d73d41ae16ec49d5169ea737ea61c0e0bf28d023bd6661d06b708c806eb" ;;
    Darwin-arm64)
        V_ARCHIVE="v_macos_arm64.zip"
        V_SHA256="226c96c63d8caa6909fc91a8026e8fbffa30264fec4dc0495b9e1536a98f6c7c" ;;
    MINGW*|MSYS*|CYGWIN*) die "Windows unsupported. Use WSL." ;;
    *) die "unsupported system: $(uname -s) $(uname -m)" ;;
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

is_project() {
    grep -qsx "project := \"${BINARY}\"" "$1/Justfile"
}

resolve_repo() {
    local here
    here="$(dirname "${BASH_SOURCE[0]:-.}")"
    if is_project "$here"; then (cd "$here" && pwd); return; fi
    if is_project .; then pwd; return; fi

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
# Toolchain (a C compiler and V) + build from source
# ============================================================================
compiles_c() {
    printf '#include <stdio.h>\nint main(void) { return 0; }\n' \
        | cc -x c - -o "$TMP_DIR/check" 2>/dev/null
}

need_c_compiler() {
    if compiles_c; then return; fi
    if [ "$(uname -s)" = Darwin ]; then
        die "no C compiler; run 'xcode-select --install', then re-run"
    fi
    info "installing gcc, because V builds through C"
    if   have apt-get; then pkg_install gcc libc6-dev
    elif have apk;     then pkg_install gcc musl-dev
    else                    pkg_install gcc; fi
    compiles_c || die "cc cannot build a C program; install gcc with the C headers, then re-run"
}

fetch_v() {
    if [ ! -x "$V_HOME/v" ]; then
        have unzip || { info "installing unzip"; pkg_install unzip; }
        info "downloading V ${V_VERSION}"
        download "${V_DOWNLOADS}/${V_ARCHIVE}" "$TMP_DIR/v.zip" \
            || die "failed to download ${V_ARCHIVE} from github.com/vlang/v"
        [ "$(sha256_of "$TMP_DIR/v.zip")" = "$V_SHA256" ] \
            || die "${V_ARCHIVE} does not match its checksum"
        unzip -q "$TMP_DIR/v.zip" -d "$TMP_DIR" || die "failed to unpack V"
        "$TMP_DIR/v/v" version >/dev/null 2>&1 \
            || die "the V ${V_VERSION} release does not run here, it needs glibc; install V yourself, then re-run"
        mkdir -p "$(dirname "$V_HOME")"
        mv "$TMP_DIR/v" "$V_HOME"
    fi
    if ! have v; then
        mkdir -p "$INSTALL_DIR"
        ln -sf "$V_HOME/v" "$INSTALL_DIR/v"
        ok "V ${V_VERSION} -> $INSTALL_DIR/v"
    fi
    export PATH="$V_HOME:$PATH"
}

need_v() {
    local current=""
    if have v; then
        current="$(v version 2>/dev/null | cut -d' ' -f2)" || current=""
        if [ -n "$current" ] && at_least "$V_VERSION" "$current"; then ok "V $current"; return; fi
        warn "$(command -v v) is not V ${V_VERSION} or newer; building with a private copy"
    fi
    fetch_v
}

build_from_source() {
    info "building ${BINARY}"
    VTMP="$TMP_DIR" v -prod -o "$TMP_DIR/$BINARY" src/ || die "the build failed"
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
    need_v
    build_from_source
    wire_path

    header "Verify"
    version="$("$INSTALL_DIR/$BINARY" version)" || die "${BINARY} does not start"
    ok "$version -> $INSTALL_DIR/$BINARY"

    printf '\n%s\n\n' "  ${GREEN}${BOLD}${BINARY} is ready.${RESET}" >&2
    path_hint
    if have just; then
        printf '%s\n' "  ${DIM}dev commands:${RESET}  just" >&2
    fi
    cat >&2 <<FOOTER
  ${DIM}quick start:${RESET}
    ${CYAN}sudo iptables-save | ${BINARY} analyze -${RESET}   check the firewall of this machine
    ${CYAN}${BINARY} harden -s ssh,https -f nftables${RESET}  write a hardened ruleset
    ${CYAN}${BINARY} export rules.txt -f nftables${RESET}     convert between iptables and nftables
    ${CYAN}${BINARY} diff old.rules new.rules${RESET}         compare two rulesets
    ${CYAN}${BINARY} help${RESET}                             everything else

  ${DIM}docs: https://github.com/${REPO_OWNER}/${REPO_NAME}/tree/${DEFAULT_BRANCH}/${PROJECT_SUBDIR}${RESET}
FOOTER
}

main "$@" </dev/null
