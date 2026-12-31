#!/usr/bin/env bash
# ©AngelaMos | 2026
# install.sh
#
# One-shot installer for tlsfp. Goes from a fresh machine to `tlsfp` on your
# PATH with the intelligence database seeded, whether run from a clone or piped
# straight from the web:
#
#   curl -fsSL https://angelamos.com/tlsfp/install.sh | bash
#
# Pass --live to also grant the capability live capture needs.

set -euo pipefail
# With CDPATH set, cd prints where it went, which would end up in a path below
unset CDPATH

# ============================================================================
# Config
# ============================================================================
REPO_OWNER="CarterPerez-dev"
REPO_NAME="Cybersecurity-Projects"
SUBDIR="PROJECTS/intermediate/ja3-ja4-tls-fingerprinting"
BINARY="tlsfp"
TAGLINE="JA3/JA4 TLS fingerprinting, intel matching, anomaly detection"
REPO_URL="https://github.com/${REPO_OWNER}/${REPO_NAME}.git"
DEFAULT_BRANCH="main"

# FoxIO's list of fingerprints comes from FoxIO, because their terms apply to it
# and not the ones of this project; NOTICE.md says more. It has a few kilobytes, so
# the limits are for whatever else may answer.
FOXIO_LIST_URL="${FOXIO_LIST_URL:-https://raw.githubusercontent.com/FoxIO-LLC/ja4/main/ja4plus-mapping.csv}"
FOXIO_LIST_TIMEOUT="${FOXIO_LIST_TIMEOUT:-30}"      # seconds
FOXIO_LIST_MAX_BYTES=1048576
FOXIO_LIST_FILE="ja4plus-mapping.csv"
FOXIO_LIST_NAME="FoxIO ja4plus-mapping"             # what tlsfp calls it

# All that capturing takes, promiscuous mode included. A program that reads what
# strangers send should have no other right.
CAPTURE_CAP="cap_net_raw=eip"

START_PATH="$PATH"
[ -n "${HOME:-}" ] || { unset HOME; export HOME=~; }
CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}"
CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}"
for folder in CARGO_HOME RUSTUP_HOME; do
    case "${!folder:-/}" in /*) ;; *) export "$folder=$PWD/${!folder}" ;; esac
done
INSTALL_DIR="${TLSFP_PREFIX:-${CARGO_HOME:-$HOME/.cargo}}"
DO_LIVE=0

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
    printf '%s' "${CYAN}${BOLD}" >&2
    cat >&2 <<'ART'

   _   _      __
  | |_| |___ / _|_ __
  | __| / __| |_| '_ \
  | |_| \__ \  _| |_) |
   \__|_|___/_| | .__/
                |_|
ART
    printf '%s\n' "${RESET}" >&2
    printf '%s\n' "  ${DIM}${TAGLINE}${RESET}" >&2
}

# ============================================================================
# Privilege + package-manager fan
# ============================================================================
SUDO=""
AS_ROOT=""
if [ "$(id -u)" -ne 0 ]; then
    if   have sudo; then SUDO="sudo"
    elif have doas; then SUDO="doas"
    else AS_ROOT=" as root"; fi
fi

RUNS_AS="$(id -un 2>/dev/null || true)"
CALLER="${SUDO_USER:-}" CALLED_WITH=sudo
if [ -z "$CALLER" ]; then CALLER="${DOAS_USER:-}" CALLED_WITH=doas; fi
if [ "$CALLER" = "$RUNS_AS" ]; then CALLER=""; fi

BECOME_ROOT="${SUDO:+$SUDO }"
if [ -n "$CALLER" ]; then BECOME_ROOT="$CALLED_WITH "; fi

pkg_install() {
    if   have apt-get; then $SUDO apt-get update -y || warn "apt update had errors; continuing"
                            $SUDO apt-get install -y --no-install-recommends "$@"
    elif have dnf;     then $SUDO dnf install -y "$@"
    elif have pacman;  then pacman_install "$@"
    elif have zypper;  then $SUDO zypper install -y "$@"
    elif have apk;     then $SUDO apk add "$@"
    elif have brew;    then brew install "$@"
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

# download_list DEST: gets FoxIO's list, or says why not. Only the newer versions of
# curl stop at a size, and wget has no limit for the whole time.
download_list() {
    local status=0
    if ! have curl && ! have wget; then
        warn "neither curl nor wget is installed, and downloading FoxIO's list takes one of them"
        LIST_ADVICE="once curl is installed:"
        return 1
    fi
    {
        if have curl; then curl -fsSL -w '' --max-time "$FOXIO_LIST_TIMEOUT" "$FOXIO_LIST_URL"
        else timeout "$FOXIO_LIST_TIMEOUT" wget -q --tries=1 -O - "$FOXIO_LIST_URL"; fi
    } | head -c "$((FOXIO_LIST_MAX_BYTES + 1))" > "$1" || status=$?
    # A download that was cut off here fails as well, so the size comes first
    if [ "$(wc -c < "$1")" -gt "$FOXIO_LIST_MAX_BYTES" ]; then
        warn "${FOXIO_LIST_URL} sent more than ${FOXIO_LIST_MAX_BYTES} bytes and was cut off"
        return 1
    fi
    case "$status" in
        0) return 0 ;;
        28|124|143) # how curl, timeout, and the timeout of BusyBox say that the time is up
            warn "could not download ${FOXIO_LIST_URL} within ${FOXIO_LIST_TIMEOUT} seconds" ;;
        *) warn "could not download ${FOXIO_LIST_URL}" ;;
    esac
    return 1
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
  --live         also grant the live-capture capability, which takes the rights
                 of root
  --prefix DIR   install root, ${BINARY} goes into DIR/bin (default: ${INSTALL_DIR})
  -h, --help     this help

env overrides:
  FOXIO_LIST_URL       where FoxIO's list of fingerprints comes from
  FOXIO_LIST_TIMEOUT   how many seconds its download may take (default: 30)
USAGE
}
while [ $# -gt 0 ]; do
    case "$1" in
        --live) DO_LIVE=1; shift ;;
        --prefix) [ $# -ge 2 ] || die "--prefix needs a directory"
                  INSTALL_DIR="$2"; shift 2 ;;
        --prefix=*) INSTALL_DIR="${1#*=}"; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown option: $1 (try --help)" ;;
    esac
done
case "$INSTALL_DIR" in
    "")      die "--prefix needs a directory" ;;
    /*)      ;;
    \~|\~/*) INSTALL_DIR="$HOME${INSTALL_DIR#\~}" ;; # no shell expands it behind --prefix=
    *)       INSTALL_DIR="$PWD/$INSTALL_DIR" ;;
esac
INSTALL_DIR="${INSTALL_DIR%/}/bin"
case "$CACHE_DIR" in /*) ;; *) CACHE_DIR="$PWD/$CACHE_DIR"; export XDG_CACHE_HOME="$CACHE_DIR" ;; esac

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

send_to_the_owner() {
    local with="$1" owner
    owner="$(owner_of "$INSTALL_DIR")"
    [ -n "$owner" ] \
        || die "$INSTALL_DIR belongs to somebody without a name on this system; choose another directory with --prefix"
    if   [ -z "$with" ];      then with="as $owner"
    elif [ "$owner" = root ]; then with="with $with"
    else                           with="with $with -u $owner"; fi
    die "$INSTALL_DIR belongs to $owner; run this $with or choose another directory with --prefix"
}

leave_the_home_that_sudo_kept() {
    local caller="${SUDO_USER:-}" tool=sudo refusal folder
    if [ -z "$caller" ]; then caller="${DOAS_USER:-}" tool=doas; fi
    if [ -n "$caller" ]; then
        refusal="run this as $caller, without $tool; it asks for the rights of root where it needs them"
        if [ "$(id -u)" -eq 0 ] && ! is_ours "$INSTALL_DIR"; then
            [ "$(owner_of "$INSTALL_DIR")" = "$caller" ] || send_to_the_owner "$tool"
            die "$refusal"
        fi
        if [ ! -O "$HOME" ]; then
            case "$INSTALL_DIR/" in "$HOME"/*) die "$refusal" ;; esac
            unset HOME
            export HOME=~
        fi
    elif [ "$(id -u)" -ne 0 ]; then
        return
    fi
    for folder in XDG_CACHE_HOME XDG_CONFIG_HOME ZDOTDIR "$@"; do
        is_ours "${!folder:-$HOME}" || unset "$folder"
    done
    CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}"
    CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}"
}
leave_the_home_that_sudo_kept CARGO_HOME RUSTUP_HOME XDG_DATA_HOME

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

need_install_dir() {
    local folder="$INSTALL_DIR"
    until [ -e "$folder" ] || [ -L "$folder" ]; do folder="$(dirname "$folder")"; done
    if [ -d "$folder" ] && [ -w "$folder" ]; then return; fi
    case "$INSTALL_DIR/" in "$HOME"/*) ;; *) [ ! -e "$folder" ] || [ -O "$folder" ] || send_to_the_owner "$SUDO" ;; esac
    die "cannot write to $INSTALL_DIR; choose another directory with --prefix"
}

case "${XDG_DATA_HOME:-}" in /*) DATA_DIR="$XDG_DATA_HOME" ;; *) DATA_DIR="$HOME/.local/share" ;; esac

# ============================================================================
# OS
# ============================================================================
OS="$(uname -s)"
case "$OS" in
    Linux) OS="linux" ;;
    Darwin) OS="darwin" ;;
    MINGW*|MSYS*|CYGWIN*) die "Windows unsupported. Use WSL." ;;
    *) die "unsupported OS: $OS" ;;
esac

# ============================================================================
# Bootstrap
# ============================================================================
is_project() { [ -f "$1/Cargo.toml" ] && [ -d "$1/crates/${BINARY}" ]; }

clone_repo() {
    if git clone -c core.autocrlf=false --depth 1 --filter=blob:none --sparse --branch "$DEFAULT_BRANCH" --quiet "$REPO_URL" "$1" \
        && git -C "$1" sparse-checkout set "$SUBDIR" >&2; then
        return
    fi
    rm -rf "$1"
    git clone -c core.autocrlf=false --depth 1 --branch "$DEFAULT_BRANCH" --quiet "$REPO_URL" "$1"
}

clone_at_hand() {
    local folder
    for folder in "$(cd "$(dirname "${BASH_SOURCE[0]:-.}")" && pwd)" "$PWD"; do
        if is_project "$folder"; then printf '%s\n' "$folder"; return; fi
    done
    return 1
}

resolve_project() {
    trap 'exit 130' INT # $( ) starts without the traps of the script
    if clone_at_hand; then return; fi
    cd / # git fails in a folder whose path it cannot open

    have git || { warn "git missing, installing it"; pkg_install git ca-certificates; }
    have git || die "could not install git; install it then re-run"
    local cache="$CACHE_DIR/$BINARY-src" kept
    if is_project "$cache/$SUBDIR"; then
        info "updating cached clone at $cache"
        git -C "$cache" pull --ff-only --quiet 2>/dev/null || warn "pull failed; using existing clone"
    else
        # It gets its name when it is complete, because git takes the rest of
        # one that was interrupted for an up to date clone without files
        info "cloning ${REPO_URL} (only ${SUBDIR})"
        rm -rf "$cache.part"
        clone_repo "$cache.part" || die "clone failed from ${REPO_URL}"
        is_project "$cache.part/$SUBDIR" || die "${REPO_URL} has no ${SUBDIR}"
        if [ -e "$cache" ]; then
            kept="$cache.$(date +%Y%m%d-%H%M%S)"
            mv "$cache" "$kept" || die "cannot rename $cache"
            warn "$cache is incomplete or was changed. It is kept as $kept, and a new clone takes its place"
        fi
        mv "$cache.part" "$cache"
    fi
    printf '%s\n' "$cache/$SUBDIR"
}

# ============================================================================
# System build dependencies (libpcap + a C toolchain for bundled SQLite)
# ============================================================================
can_link() {
    have cc && { [ -e /usr/include/pcap/pcap.h ] || [ -e /usr/include/pcap.h ]; }
}

need_system_deps() {
    if [ "$OS" = darwin ] || can_link; then return; fi
    info "installing build dependencies (libpcap headers + C toolchain)"
    if   have apt-get; then pkg_install libpcap-dev pkg-config build-essential
    elif have dnf;     then # Rocky and Alma keep the headers in crb, which is off
                            pkg_install libpcap-devel pkgconf-pkg-config gcc make \
                                || pkg_install --enablerepo=crb libpcap-devel pkgconf-pkg-config gcc make
    elif have pacman;  then pkg_install libpcap pkgconf base-devel
    elif have zypper;  then pkg_install libpcap-devel pkg-config gcc make
    elif have apk;     then pkg_install libpcap-dev pkgconfig build-base
    else
        warn "unknown package manager; make sure the libpcap headers and a C compiler are installed"
        return
    fi || true
    can_link || die "could not install a C compiler and the libpcap headers; install them then re-run"
}

# ============================================================================
# Toolchain (Rust) + build from source
# ============================================================================
leave_the_settings_of_the_user() {
    local setting
    for setting in $(compgen -e); do
        case "$setting" in
            HOME|PATH|TERM|TMPDIR|ZDOTDIR|XDG_*|*_proxy|*_PROXY|SSL_CERT_*|CURL_CA_BUNDLE) ;;
            *) export -n "${setting?}" ;;
        esac
    done
}

fetch_rust() {
    leave_the_settings_of_the_user
    cd / # cargo and rustup obey the files in all folders above this one
    export CARGO_HOME="$TMP_DIR/cargo" RUSTUP_HOME="$TMP_DIR/rustup" RUSTUP_TOOLCHAIN="$RUST"
    export RUSTUP_INIT_SKIP_PATH_CHECK=yes PATH="$TMP_DIR/cargo/bin:$PATH"
    case "$(command -v curl || true)" in
        ""|*/snap/*) have wget || pkg_install wget ca-certificates || true ;; # rustup refuses the curl of snap
    esac
    info "downloading Rust ${RUST} for this build only"
    download https://sh.rustup.rs "$TMP_DIR/rustup.sh" || die "cannot reach sh.rustup.rs to download Rust"
    sh "$TMP_DIR/rustup.sh" -y --no-modify-path --profile minimal --default-toolchain "$RUST" >/dev/null \
        || die "failed to download Rust ${RUST}"
    ok "$(cargo --version)"
}

need_toolchain() {
    local current needed
    needed="$(sed -nE 's/^rust-version = "([^"]+)".*/\1/p' Cargo.toml)"
    RUST="$(sed -nE 's/^channel = "([^"]+)".*/\1/p' rust-toolchain.toml 2>/dev/null || echo stable)"
    current=""
    if have cargo; then current="$(cargo --version | cut -d' ' -f2)" || current=""; fi
    if [ -n "$current" ] \
        && [ "$(printf '%s\n%s\n' "$needed" "$current" | sort -V | head -n1)" = "$needed" ]; then
        ok "cargo $current"
        return
    fi
    if [ -n "$current" ]; then
        warn "cargo $current is older than ${needed} and cannot build this"
    fi
    fetch_rust
}

build_from_source() {
    local project="$1"
    info "building ${BINARY}, which takes a few minutes"
    if cargo build --release --locked --manifest-path "$project/Cargo.toml" --bin "$BINARY" \
        --target-dir "$TMP_DIR/target" >&2 && mv "$TMP_DIR/target/release/$BINARY" "$TMP_DIR/"; then
        return
    fi
    [ ! -d "$TMP_DIR/cargo" ] || die "the build failed"
    warn "the build with your Rust failed; trying again with one for this build only"
    fetch_rust
    build_from_source "$project"
}

is_for_everybody() {
    [ "$(id -u)" -eq 0 ] || return 1
    case "$INSTALL_DIR/" in "$HOME"/*) return 1 ;; esac
}

install_binary() {
    if is_for_everybody; then umask 022; fi
    { mkdir -p "$INSTALL_DIR" && NEW_BINARY="$INSTALL_DIR/$BINARY.part" \
        && install -m 0755 "$TMP_DIR/$BINARY" "$NEW_BINARY"; } \
        || die "cannot write to $INSTALL_DIR; choose another directory with --prefix"
    "$NEW_BINARY" --help >/dev/null || die "the new ${BINARY} does not start, so it was not installed"
    mv -f "$NEW_BINARY" "$INSTALL_DIR/$BINARY"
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
        NEW_SHELL="add that line and ${NEW_SHELL#add that line and }"
    fi
}

add_to_path_of_fish() {
    local folder="$CONFIG_DIR/fish/conf.d"
    local line="contains -- \"$INSTALL_DIR\" \$PATH; or set -gx PATH \"$INSTALL_DIR\" \$PATH"
    if { mkdir -p "$folder" && printf '%s\n' "$line" > "$folder/$BINARY.fish"; } 2>/dev/null; then
        ok "added $INSTALL_DIR to PATH in $folder/$BINARY.fish"
    else
        warn "cannot write to $folder/$BINARY.fish. Add this line to it yourself:  $line"
        NEW_SHELL="add that line and open a new one"
    fi
}

folder_of_zshrc() {
    local answer
    answer="$(zsh -c 'printf "\n%s" "${ZDOTDIR:-$HOME}"' 2>/dev/null || printf '\n%s' "${ZDOTDIR:-$HOME}")"
    printf '%s\n' "${answer##*$'\n'}"
}

others_can_change() {
    local folder="$1"
    while [ -O "$folder" ] && [ ! "$folder" -ef / ]; do folder="$(dirname "$folder")"; done
    [ ! -O "$folder" ]
}

wire_path() {
    case ":$START_PATH:" in *":$INSTALL_DIR:"*) ok "$INSTALL_DIR already on PATH"; return ;; esac
    if is_for_everybody && others_can_change "$INSTALL_DIR"; then
        NEW_SHELL="add $INSTALL_DIR to the PATH of whoever uses it"
        return
    fi
    local login
    case "$(basename "${SHELL:-bash}")" in
        zsh)  add_to_path_in "$(folder_of_zshrc)/.zshrc" ;;
        fish) add_to_path_of_fish ;;
        bash) # A terminal on Linux starts a bash that reads .bashrc and nothing
              # else. One on macOS and a login over ssh read the first of the
              # others, which often reads .bashrc in turn. Creating .bash_profile
              # would switch off the user's .bash_login or .profile.
              add_to_path_in "$HOME/.bashrc"
              for login in "$HOME/.bash_profile" "$HOME/.bash_login" "$HOME/.profile"; do
                  [ -f "$login" ] && break
              done
              grep -qs '^[^#]*bashrc' "$login" || add_to_path_in "$login" ;;
        sh|ash|dash|*ksh*)
              # What other shells read in a new terminal is up to each of them.
              # All of them read this at a login.
              NEW_SHELL="log in again"
              add_to_path_in "$HOME/.profile" ;;
        *)    NEW_SHELL="" ;;
    esac
    export PATH="$INSTALL_DIR:$PATH"
}

older_copy_hint() {
    local caller="${SUDO_USER:-${DOAS_USER:-}}" home older
    if [ -z "$caller" ] || ! is_for_everybody; then return; fi
    home="$(getent passwd "$caller" 2>/dev/null | cut -d: -f6)" || return 0
    for older in "$home/.local/bin/$BINARY" "$home/.cargo/bin/$BINARY"; do
        if [ -x "$older" ] && [ ! "$older" -ef "$INSTALL_DIR/$BINARY" ]; then
            warn "if your terminal still runs $older, delete that file"
        fi
    done
}

path_hint() {
    local found user caller="${SUDO_USER:-}" tool=sudo terminal="your terminal"
    older_copy_hint
    found="$(PATH="$START_PATH" command -v "$BINARY" || true)"
    if [ "$found" -ef "$INSTALL_DIR/$BINARY" ]; then return; fi
    case ":$START_PATH:" in
        *":$INSTALL_DIR:"*)
            warn "$found comes first on your PATH, so typing $BINARY still runs that one"
            return ;;
    esac
    user="$(id -un 2>/dev/null || true)"
    if [ -z "$caller" ]; then caller="${DOAS_USER:-}" tool=doas; fi
    # su leaves the name of whoever becomes root in USER
    if [ -z "$caller" ] && [ "$(id -u)" -eq 0 ] && id "${USER:-}" >/dev/null 2>&1; then caller="${USER:-}" tool=su; fi
    if [ "${caller:-$user}" != "$user" ] && [ -O "$HOME" ]; then
        case "$INSTALL_DIR/" in
            "$HOME"/*) warn "$BINARY is installed for $user only; to use it as $caller, run the installer again without $tool"
                       terminal="a terminal of $user" ;;
        esac
        warn "if $terminal does not find $BINARY${found:+ or still runs $found}, run:"
    elif [ -z "$NEW_SHELL" ]; then
        warn "add $INSTALL_DIR to the front of the PATH in the settings of $(basename "$SHELL") yourself"
        return
    elif [ -n "$found" ]; then
        warn "typing $BINARY in this terminal still runs $found; ${NEW_SHELL}, and delete that file if it runs there too, or run:"
    else
        warn "this terminal does not find $BINARY yet; ${NEW_SHELL}, or run:"
    fi
    printf '\n%s\n\n' "      export PATH=\"$INSTALL_DIR:\$PATH\"" >&2
}

caller_can_open() {
    local caller="${SUDO_USER:-${DOAS_USER:-}}"
    if [ "$(id -u)" -ne 0 ] || [ -z "$caller" ] || [ "$caller" = "$(id -un 2>/dev/null)" ]; then return 0; fi
    case "$1" in "$HOME"/*) return 1 ;; esac
}

# ============================================================================
# Seed the intelligence database
# ============================================================================

# What the last lines say about FoxIO's list, until it has been imported.
LIST_RESULT="not imported"
LIST_ADVICE="import it later:"

# Whether the database has the list already. An installation can be an update.
has_list() {
    local stats
    stats="$("$INSTALL_DIR/$BINARY" intel stats)"
    case "$stats" in *"$FOXIO_LIST_NAME"*) ;; *) return 1 ;; esac
}

seed_intel() {
    header "Seeding the intelligence database"
    info "loading the bundled feeds (abuse.ch SSLBL, salesforce/ja3, curated C2)"
    "$INSTALL_DIR/$BINARY" intel seed >&2 \
        || die "cannot write to $DATA_DIR/$BINARY; give the folder back to your user or set XDG_DATA_HOME"
    ok "bundled feeds loaded"

    info "fetching FoxIO's list of fingerprints"
    local list="$TMP_DIR/$FOXIO_LIST_FILE" report
    if download_list "$list"; then
        if report="$("$INSTALL_DIR/$BINARY" intel import "$list")"; then
            printf '%s\n' "$report" >&2
            ok "FoxIO's list imported"
            read -r LIST_RESULT <<< "$report"
            LIST_ADVICE="import it again:"
            return
        fi
        warn "what ${FOXIO_LIST_URL} sent cannot be imported"
    fi
    if has_list; then
        LIST_RESULT="not updated, the database keeps the copy it has"
    else
        warn "tlsfp works without it; the last lines say how to import the list later"
    fi
}

# The command that downloads and imports the list, for the user to type. FoxIO's
# list is replaced as a whole, so nothing is imported unless all of it arrived.
import_command() {
    local fetch="curl -fsSLo"
    if ! have curl && have wget; then fetch="wget -qO"; fi
    printf '%s %s %q && %s intel import %s' \
        "$fetch" "$FOXIO_LIST_FILE" "$FOXIO_LIST_URL" "$BINARY" "$FOXIO_LIST_FILE"
}

# ============================================================================
# Live-capture capability
# ============================================================================

# Where setcap is. Debian has it in /usr/sbin, which only root has on PATH.
find_setcap() { sh -c 'PATH="$PATH:/usr/sbin:/sbin"; command -v setcap'; }

# live_as_root INTERFACE: the command for it. root has another PATH, and a
# database of its own that nobody has seeded, so both are spelled out.
live_as_root() {
    printf '%s%q live --db %q --intel %s' "$BECOME_ROOT" "$INSTALL_DIR/$BINARY" "$DATA_DIR/$BINARY/intel.db" "$1"
}

grant_command() {
    printf '%s%q %s %q' "$BECOME_ROOT" "$1" "$CAPTURE_CAP" "$INSTALL_DIR/$BINARY"
}

install_setcap() {
    trap 'exit 130' INT
    if   have apt-get; then pkg_install libcap2-bin
    elif have zypper;  then pkg_install libcap-progs
    else                    pkg_install libcap; fi
}

# The kernel does it wherever a filesystem is mounted with nosuid, as some homes are
ignores_capabilities() {
    local mounted_at
    mounted_at="$(df -P "$1" 2>/dev/null | awk 'NR == 2 { print $NF }')"
    awk -v at="$mounted_at" '$2 == at { options = $4 } END { exit options !~ /(^|,)nosuid(,|$)/ }' /proc/self/mounts
}

grant_live() {
    header "Enabling live capture"
    if [ "$OS" = "darwin" ]; then
        warn "macOS has no setcap; run live capture as root:"
        warn "  $(live_as_root en0)"
        return
    fi
    local bin="$INSTALL_DIR/$BINARY" setcap
    if ignores_capabilities "$bin"; then
        warn "$INSTALL_DIR is on a filesystem with the option nosuid, where capabilities have no effect. Run live capture as root:"
        warn "  $(live_as_root any)"
        warn "or choose a directory elsewhere with --prefix, such as /usr/local"
        return
    fi
    if ! setcap="$(find_setcap)"; then
        info "installing setcap"
        (install_setcap) || true
        setcap="$(find_setcap)" || true
    fi
    if [ -n "$setcap" ] && $SUDO "$setcap" "$CAPTURE_CAP" "$bin"; then
        # Where a program may not have it, as in most containers, the kernel
        # refuses to start one that asks.
        if "$bin" --version >/dev/null 2>&1; then
            ok "live capture enabled for $bin (no sudo needed to run ${BINARY} live)"
        else
            $SUDO "$setcap" -r "$bin"
            warn "this system does not let programs have CAP_NET_RAW, so live capture will not run here"
        fi
    elif [ -n "$setcap" ]; then
        warn "could not grant the capability. Grant it later${AS_ROOT} with:"
        warn "  $(grant_command "$setcap")"
        warn "or run live capture as root:"
        warn "  $(live_as_root any)"
    else
        warn "could not install setcap, which grants the capability. Run live capture as root:"
        warn "  $(live_as_root any)"
    fi
}

live_hint() {
    local setcap
    setcap="$(find_setcap)" || true
    if [ "$OS" = "darwin" ]; then
        printf '%s\n' "  ${DIM}live capture needs root:${RESET} ${CYAN}$(live_as_root en0)${RESET}" >&2
    elif [ -z "$AS_ROOT" ]; then
        printf '%s\n' "  ${DIM}live capture needs a capability (then NO sudo):${RESET}  run the installer again with ${CYAN}--live${RESET}" >&2
        if [ -n "$setcap" ]; then
            printf '%s\n' "  ${DIM}or grant now:${RESET}  ${CYAN}$(grant_command "$setcap")${RESET}" >&2
        fi
    elif [ -n "$setcap" ]; then
        printf '%s\n' "  ${DIM}live capture needs a capability. Grant it as root with:${RESET}  ${CYAN}$(grant_command "$setcap")${RESET}" >&2
    else
        printf '%s\n' "  ${DIM}live capture needs root:${RESET} ${CYAN}$(live_as_root any)${RESET}" >&2
    fi
}

# ============================================================================
# Main
# ============================================================================
next_steps() {
    local project="$1"
    printf '\n%s\n\n' "  ${GREEN}${BOLD}${BINARY} is ready.${RESET}" >&2
    path_hint
    if [ -n "$CALLER" ] && caller_can_open "$INSTALL_DIR"; then
        warn "the intelligence database is there for $RUNS_AS only; for one of your own, run: $BINARY intel seed"
    fi
    cat >&2 <<FOOTER
  ${DIM}fingerprint a capture:${RESET}   ${CYAN}${BINARY} pcap --intel capture.pcap${RESET}
  ${DIM}fingerprint live:${RESET}        ${CYAN}${BINARY} live --intel any${RESET}
  ${DIM}detect anomalies:${RESET}        ${CYAN}${BINARY} live --detect any${RESET}
  ${DIM}inspect the intel db:${RESET}    ${CYAN}${BINARY} intel stats${RESET}
  ${DIM}look one up:${RESET}             ${CYAN}${BINARY} intel lookup ja3 <hash>${RESET}

  ${DIM}FoxIO's list:${RESET}            ${LIST_RESULT}
  ${DIM}$(printf '%-25s' "$LIST_ADVICE")${RESET}${CYAN}$(import_command)${RESET}

FOOTER
    if [ "$DO_LIVE" -eq 0 ]; then live_hint; fi
    # The recipes call cargo, and a copy that this installer brought is deleted.
    # The just of Ubuntu 24.04 is too old to read them.
    if caller_can_open "$project" && [ ! -d "$TMP_DIR/cargo" ] && just --list >/dev/null 2>&1; then
        printf '%s\n' "  ${DIM}dev commands:${RESET}            ${CYAN}cd $(printf '%q' "$project") && just${RESET}" >&2
    fi
    if [ "$project" = "$CACHE_DIR/$BINARY-src/$SUBDIR" ]; then
        printf '%s\n' "  ${DIM}source code:${RESET}             $CACHE_DIR/$BINARY-src, kept for the next update; you can delete it" >&2
    fi
    printf '%s\n' "  ${DIM}docs: https://github.com/${REPO_OWNER}/${REPO_NAME}/tree/${DEFAULT_BRANCH}/${SUBDIR}${RESET}" >&2
}

main() {
    banner
    if [ -d "$INSTALL_DIR/$BINARY" ]; then
        die "$INSTALL_DIR/$BINARY is a folder; choose another directory with --prefix"
    fi
    if [ -e "$INSTALL_DIR/$BINARY" ]; then
        info "existing install at $INSTALL_DIR/$BINARY, updating"
    fi

    local project
    local -a folders=("$INSTALL_DIR" "$CACHE_DIR" "$DATA_DIR/$BINARY/intel.db")
    clone_at_hand >/dev/null || folders+=("$CACHE_DIR/$BINARY-src")
    need_our_folders "${folders[@]}"
    need_install_dir
    make_tmp_dir
    project="$(resolve_project)"
    cd "$project"
    header "Build"
    # In this order, because the cargo of rustup does not start on Alpine
    # without a library that comes with the compiler
    need_system_deps
    need_toolchain
    build_from_source "$project"
    install_binary
    wire_path
    seed_intel
    if [ "$DO_LIVE" -eq 1 ]; then grant_live; fi

    header "Verify"
    ok "$("$INSTALL_DIR/$BINARY" --version)"
    next_steps "$project"
}

main </dev/null
