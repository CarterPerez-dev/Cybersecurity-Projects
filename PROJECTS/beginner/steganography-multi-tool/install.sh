#!/usr/bin/env bash
# ©AngelaMos | 2026
# install.sh
#
# One-shot installer for crypha. Takes a fresh machine to `crypha` runnable by
# its bare name in every new terminal, whether run from a clone or piped from a
# domain via curl. Prefers a prebuilt release binary (no Go needed); falls back
# to building from source, with a verified Go from a temporary directory if
# yours is missing.

set -euo pipefail

# ============================================================================
# CONFIG
# ============================================================================
REPO_OWNER="CarterPerez-dev"
REPO_NAME="crypha"
BINARY="crypha"
TAGLINE="Hide a message or a file in an image, audio, QR, text, or PDF."
REPO_URL="https://github.com/${REPO_OWNER}/${REPO_NAME}.git"
START_PATH="$PATH"
INSTALL_DIR="${CRYPHA_INSTALL_DIR:-$HOME/.local/bin}"
DEFAULT_BRANCH="main"
# The oldest Go that fetches the version go.mod asks for by itself
GO_MIN="1.21"
PREBUILT="${CRYPHA_PREBUILT:-1}"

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
   ╭───────────────────────╮
   │      c r y p h a      │
   ╰───────────────────────╯
ART
    printf '%s\n' "${RESET}" >&2
    printf '%s\n' "  ${DIM}${TAGLINE}${RESET}" >&2
}

# ============================================================================
# Privilege + package-manager fan
# ============================================================================
SUDO=""
if [ "$(id -u)" -ne 0 ]; then
    if have sudo; then SUDO="sudo"; fi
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

environment:
  CRYPHA_PREBUILT=0   build from source instead of downloading a release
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
    Linux) OS="linux" ;; Darwin) OS="darwin" ;;
    MINGW*|MSYS*|CYGWIN*) die "Windows unsupported. Use WSL, or: go install github.com/${REPO_OWNER}/${REPO_NAME}/cmd/${BINARY}@latest" ;;
    *) die "unsupported OS: $OS" ;;
esac
case "$ARCH" in
    x86_64|amd64) ARCH="amd64" ;; aarch64|arm64) ARCH="arm64" ;;
    *) die "unsupported arch: $ARCH" ;;
esac

# ============================================================================
# Bootstrap
# ============================================================================
resolve_repo() {
    if grep -qx "module github.com/${REPO_OWNER}/${REPO_NAME}" ./go.mod 2>/dev/null; then pwd; return; fi
    have git || { warn "git missing, installing it"; pkg_install git >&2; }
    have git || die "could not install git; install it then re-run"
    local cache="${XDG_CACHE_HOME:-$HOME/.cache}/${BINARY}"
    if [ -d "$cache/.git" ]; then
        info "updating cached clone at $cache"
        git -C "$cache" pull --ff-only --quiet 2>/dev/null || warn "pull failed; using existing clone"
    else
        info "cloning ${REPO_URL}"
        git clone --depth 1 --branch "$DEFAULT_BRANCH" --quiet "$REPO_URL" "$cache" \
            || die "clone failed from ${REPO_URL}"
    fi
    printf '%s\n' "$cache"
}

# ============================================================================
# Toolchain (Go) + build from source
# ============================================================================
fetch_go() {
    local latest archive wanted
    TMP_DIR="${TMP_DIR:-$(mktemp -d)}"
    download "https://go.dev/VERSION?m=text" "$TMP_DIR/version" \
        || die "cannot reach go.dev to download Go"
    latest="$(head -n1 "$TMP_DIR/version")"
    archive="${latest}.${OS}-${ARCH}.tar.gz"

    info "downloading ${latest} for this build only"
    download "https://dl.google.com/go/${archive}" "$TMP_DIR/go.tgz" \
        || die "failed to download ${archive}"
    download "https://dl.google.com/go/${archive}.sha256" "$TMP_DIR/go.sha256" \
        || die "failed to download the checksum of ${archive}"
    wanted="$(cut -d' ' -f1 "$TMP_DIR/go.sha256")"
    [ "$(sha256_of "$TMP_DIR/go.tgz")" = "$wanted" ] \
        || die "${archive} does not match its checksum"

    tar -C "$TMP_DIR" -xzf "$TMP_DIR/go.tgz" || die "failed to extract Go"
    export PATH="$TMP_DIR/go/bin:$PATH"
    export GOPATH="$TMP_DIR/gopath" GOCACHE="$TMP_DIR/gocache" GOFLAGS="-modcacherw"
    export XDG_CONFIG_HOME="$TMP_DIR/config"
    ok "$(go env GOVERSION), checksum verified"
}

need_toolchain() {
    export GOTOOLCHAIN=auto
    local current=""
    if have go; then
        current="$(cd / && go env GOVERSION 2>/dev/null | sed 's/^go//')" || current=""
    fi
    if [ -n "$current" ] \
        && [ "$(printf '%s\n%s\n' "$GO_MIN" "$current" | sort -V | head -n1)" = "$GO_MIN" ]; then
        ok "go $current"
        return
    fi
    if [ -n "$current" ]; then
        warn "go $current is older than ${GO_MIN} and cannot build this"
    fi
    fetch_go
}

build_from_source() {
    info "building ${BINARY} (static, CGO-free binary; give it a minute)"
    mkdir -p "$INSTALL_DIR"
    CGO_ENABLED=0 GOBIN="$INSTALL_DIR" go install ./cmd/crypha || die "go install failed"
    ok "installed ${BINARY} -> ${INSTALL_DIR}/${BINARY}"
}

try_prebuilt() {
    [ "$PREBUILT" = "1" ] || return 1
    local ver archive url
    ver="$(download "https://api.github.com/repos/${REPO_OWNER}/${REPO_NAME}/releases/latest" /dev/stdout 2>/dev/null \
          | grep '"tag_name":' | sed -E 's/.*"([^"]+)".*/\1/')" || true
    [ -n "$ver" ] || return 1
    archive="${BINARY}_${ver#v}_${OS}_${ARCH}.tar.gz"
    url="https://github.com/${REPO_OWNER}/${REPO_NAME}/releases/download/${ver}/${archive}"
    TMP_DIR="$(mktemp -d)"
    download "$url" "$TMP_DIR/a.tgz" || { warn "no prebuilt for ${OS}/${ARCH}; will build from source"; return 1; }
    tar -xzf "$TMP_DIR/a.tgz" -C "$TMP_DIR" || return 1
    { mkdir -p "$INSTALL_DIR" && install -m 0755 "$TMP_DIR/$BINARY" "$INSTALL_DIR/$BINARY"; } \
        || die "cannot write to $INSTALL_DIR; choose another directory with --prefix"
    ok "installed prebuilt ${ver} -> ${INSTALL_DIR}/${BINARY}"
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
    have "$BINARY" && info "existing install at $(command -v "$BINARY"), updating"

    REPO=""
    if ! try_prebuilt; then
        header "Building from source"
        REPO="$(resolve_repo)"; cd "$REPO"
        need_toolchain
        build_from_source
    fi

    header "Verify"
    "$INSTALL_DIR/$BINARY" version || die "$INSTALL_DIR/$BINARY does not run on this machine"
    ok "$BINARY -> $INSTALL_DIR/$BINARY"
    wire_path

    printf '\n%s\n\n' "  ${GREEN}${BOLD}${BINARY} is ready.${RESET}" >&2
    path_hint
    if have just && [ -n "$REPO" ] && [ -f "${REPO}/justfile" ]; then
        printf '%s\n' "  ${DIM}dev commands:${RESET}  just" >&2
    fi
    cat >&2 <<FOOTER
  ${DIM}quick start:${RESET}
    ${CYAN}${BINARY}${RESET}                  launch the guided interactive wizard
    ${CYAN}${BINARY} hide --format image -i cover.png -o secret.png -m "..."${RESET}
    ${CYAN}${BINARY} reveal secret.png${RESET}   auto-detect the carrier and extract
    ${CYAN}${BINARY} capacity -i cover.png${RESET}   how many bytes a cover can hide
    ${CYAN}${BINARY} formats${RESET}            list every carrier and its options

  ${DIM}docs: https://github.com/${REPO_OWNER}/${REPO_NAME}${RESET}
FOOTER
    return 0
}

main "$@" </dev/null
