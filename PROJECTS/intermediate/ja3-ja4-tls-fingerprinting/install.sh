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
CRATE="crates/tlsfp"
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

absolute_or() { case "$1" in /*) printf '%s' "$1" ;; *) printf '%s' "$2" ;; esac; }

if [ -n "${CARGO_HOME:-}" ]; then CARGO_HOME="$(absolute_or "$CARGO_HOME" "$PWD/$CARGO_HOME")"; fi
if [ -n "${RUSTUP_HOME:-}" ]; then RUSTUP_HOME="$(absolute_or "$RUSTUP_HOME" "$PWD/$RUSTUP_HOME")"; fi
PREFIX="${TLSFP_PREFIX:-${CARGO_HOME:-$HOME/.cargo}}"      # cargo install --root
DO_LIVE=0

# The PATH of the terminal this was started from. The script adds to its own copy
# along the way, which says nothing about what the user's shell will find.
USER_PATH="$PATH"
FOUND_BEFORE="$(command -v "$BINARY" || true)"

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
    trap '' HUP INT TERM
    if [ -n "$TMP_DIR" ]; then
        rm -rf "$TMP_DIR" 2>/dev/null || { sleep 1; rm -rf "$TMP_DIR"; }
    fi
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
    printf '%s\n' "  ${DIM}JA3/JA4 TLS fingerprinting, intel matching, anomaly detection${RESET}" >&2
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

# best-effort multi-distro install of the given package names. Package managers
# talk on stdout, where resolve_project gives its answer, so all of it is moved.
pkg_install() {
    if   have apt-get; then $SUDO apt-get update -y >/dev/null 2>&1 || warn "apt update had errors (often unrelated repos); continuing"
                            $SUDO apt-get install -y --no-install-recommends "$@"
    elif have dnf;     then $SUDO dnf install -y "$@"
    elif have pacman;  then pacman_install "$@"
    elif have zypper;  then $SUDO zypper install -y "$@"
    elif have apk;     then $SUDO apk add "$@"
    elif have brew;    then brew install "$@"
    else return 1; fi
} >&2

# The mirrors of Arch only keep the newest packages, so old lists name files
# that are gone. New lists alone would leave a half updated system, and to
# update all of it is up to its user. Only a container has no lists at all.
pacman_install() {
    if ! compgen -G "/var/lib/pacman/sync/*.db" >/dev/null; then
        $SUDO pacman -Syu --needed --noconfirm "$@"
    elif ! $SUDO pacman -S --needed --noconfirm "$@"; then
        warn "if the package lists are too old, update your system first${AS_ROOT}: ${BECOME_ROOT}pacman -Syu"
        return 1
    fi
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
        if have curl; then curl -fsSL --max-time "$FOXIO_LIST_TIMEOUT" "$FOXIO_LIST_URL"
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
install.sh: install tlsfp

  ./install.sh [options]
  curl -fsSL https://angelamos.com/${BINARY}/install.sh | bash

options:
  --live          also grant the live-capture capability (uses sudo setcap)
  --prefix DIR    install root (binary lands in DIR/bin; default: ~/.cargo/bin)
  -h, --help      this help

env overrides:
  FOXIO_LIST_URL       where FoxIO's list of fingerprints comes from
  FOXIO_LIST_TIMEOUT   how many seconds its download may take (default: 30)
USAGE
}
while [ $# -gt 0 ]; do
    case "$1" in
        --live) DO_LIVE=1; shift ;;
        --prefix) if [ $# -lt 2 ] || [ -z "$2" ]; then die "--prefix needs a directory"; fi
                  PREFIX="$2"; shift 2 ;;
        --prefix=) die "--prefix needs a directory" ;;
        --prefix=*) PREFIX="${1#*=}"; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown option: $1 (try --help)" ;;
    esac
done

# The build runs in the project's folder, and a PATH entry has to work in every
# folder, so a relative prefix is resolved while this is still the user's one.
case "$PREFIX" in
    /*) ;;
    \~|\~/*) PREFIX="$HOME${PREFIX#\~}" ;; # no shell expands it behind --prefix=
    *) PREFIX="$PWD/${PREFIX#./}" ;;
esac
CARGO_BIN_DIR="${PREFIX%/}/bin"

is_ours() {
    local folder="$1"
    until [ -e "$folder" ]; do folder="$(dirname "$folder")"; done
    [ -O "$folder" ]
}

leave_the_home_that_sudo_kept() {
    local refusal folder
    if [ -n "$CALLER" ]; then
        refusal="run this as $CALLER, without $CALLED_WITH; it asks for the rights of root where it needs them"
        if [ "$(id -u)" -eq 0 ] && ! is_ours "$PREFIX"; then die "$refusal"; fi
        if [ ! -O "$HOME" ]; then
            case "$PREFIX/" in "$HOME"/*) die "$refusal" ;; esac
            unset HOME
            export HOME=~
        fi
    elif [ "$(id -u)" -ne 0 ]; then
        return
    fi
    for folder in CARGO_HOME RUSTUP_HOME XDG_CACHE_HOME XDG_CONFIG_HOME XDG_DATA_HOME ZDOTDIR; do
        is_ours "$(absolute_or "${!folder:-}" "$HOME")" || unset "$folder"
    done
}
leave_the_home_that_sudo_kept

CACHE_DIR="$(absolute_or "${XDG_CACHE_HOME:-}" "$HOME/.cache")"
CONFIG_DIR="$(absolute_or "${XDG_CONFIG_HOME:-}" "$HOME/.config")"
DATA_DIR="$(absolute_or "${XDG_DATA_HOME:-}" "$HOME/.local/share")"
CLONE_DIR="$CACHE_DIR/$BINARY-src"

# ============================================================================
# OS
# ============================================================================
OS="$(uname -s)"
case "$OS" in
    Linux) OS="linux" ;;
    Darwin) OS="darwin" ;;
    MINGW*|MSYS*|CYGWIN*) die "Windows is not supported. Use WSL2." ;;
    *) die "unsupported OS: $OS" ;;
esac

# ============================================================================
# Bootstrap: locate the project, cloning the monorepo if piped from the web
# ============================================================================
is_project() { [ -f "$1/Cargo.toml" ] && [ -d "$1/$CRATE" ]; }

resolve_project() {
    trap 'exit 130' INT
    local here
    here="$(dirname "${BASH_SOURCE[0]:-.}")"
    if is_project .; then pwd; return; fi
    if is_project "$here"; then (cd "$here" && pwd); return; fi

    have git || { warn "git not found, installing it"; pkg_install git || die "could not install git; install it then re-run"; }
    have git || die "git is required to bootstrap tlsfp"
    local cache="$CLONE_DIR" kept
    if is_project "$cache/$SUBDIR"; then
        info "updating cached clone at $cache"
        git -C "$cache" pull --ff-only --quiet 2>/dev/null || warn "pull failed; using existing clone"
    else
        # It gets its name when it is complete, because git takes the rest of
        # one that was interrupted for an up to date clone without files
        info "cloning ${REPO_NAME}"
        git clone -c core.autocrlf=false --depth 1 --branch "$DEFAULT_BRANCH" --filter=blob:none --quiet "$REPO_URL" "$TMP_DIR/clone" \
            || die "clone failed from ${REPO_URL}"
        is_project "$TMP_DIR/clone/$SUBDIR" || die "${REPO_URL} has no ${SUBDIR}"
        if [ -e "$cache" ]; then
            kept="$cache.$(date +%Y%m%d-%H%M%S)"
            mv "$cache" "$kept" || die "cannot rename $cache"
            warn "$cache is incomplete or was changed. It is kept as $kept, and a new clone takes its place"
        fi
        mv "$TMP_DIR/clone" "$cache"
    fi
    printf '%s\n' "$cache/$SUBDIR"
}

# ============================================================================
# Rust toolchain
# ============================================================================
cargo_version() { cargo --version 2>/dev/null | awk '{print $2}'; }

new_enough() {   # new_enough NEEDED: compares major and minor with the cargo on PATH
    cargo_version | awk -F. -v needed="$1" '
        BEGIN { split(needed, n) }
        { new = $1 + 0 > n[1] + 0 || ($1 + 0 == n[1] + 0 && $2 + 0 >= n[2] + 0) }
        END { exit !new }'
}

install_rust() {
    if have rustup; then
        rustup toolchain install stable --profile minimal --no-self-update >&2
        # For this script only, whatever the user's default toolchain is
        export RUSTUP_TOOLCHAIN=stable
        return
    fi
    if have curl; then
        curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path >&2
    elif have wget; then
        wget -qO- https://sh.rustup.rs | sh -s -- -y --no-modify-path >&2
    else
        die "need curl or wget to install Rust (or install it from https://rustup.rs)"
    fi
    # In front, because a distribution may have a cargo of its own
    export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
}

ensure_rust() {
    local needed
    needed="$(awk -F'"' '/^rust-version/ { print $2 }' Cargo.toml)"
    if ! new_enough "$needed"; then
        if have cargo; then
            info "cargo $(cargo_version) is too old, tlsfp needs Rust ${needed}; installing that via rustup"
        else
            info "Rust not found, installing it via rustup"
        fi
        install_rust
        new_enough "$needed" || die "tlsfp needs Rust ${needed} or newer, and this still finds $(command -v cargo || echo "no cargo") $(cargo_version); update Rust (https://rustup.rs) and run this again"
    fi
    ok "cargo $(cargo_version)"
}

# ============================================================================
# System build dependencies (libpcap + a C toolchain for bundled SQLite)
# ============================================================================
ensure_build_deps() {
    # Only act if something is actually missing, so we never sudo for no reason.
    local cc_ok=0 pcap_ok=0
    if have cc || have gcc || have clang; then cc_ok=1; fi
    if [ -e /usr/include/pcap/pcap.h ] || [ -e /usr/include/pcap.h ] || [ -e /opt/homebrew/include/pcap/pcap.h ]; then pcap_ok=1; fi

    if [ "$OS" = "darwin" ]; then
        if [ "$pcap_ok" -eq 0 ]; then
            pkg_install libpcap pkg-config || warn "could not install libpcap via brew; build may fail"
        fi
        return
    fi

    if [ "$pcap_ok" -eq 0 ] || [ "$cc_ok" -eq 0 ]; then
        info "installing build dependencies (libpcap headers + C toolchain)"
        if   have apt-get; then pkg_install libpcap-dev pkg-config build-essential
        elif have dnf;     then pkg_install libpcap-devel pkgconf-pkg-config gcc make
        elif have pacman;  then pkg_install libpcap pkgconf base-devel
        elif have zypper;  then pkg_install libpcap-devel pkg-config gcc make
        elif have apk;     then pkg_install libpcap-dev pkgconfig build-base
        else warn "unknown package manager; make sure the libpcap headers and a C compiler are installed"; fi
    fi
}

# ============================================================================
# Build + install onto PATH
# ============================================================================
is_for_everybody() {
    [ "$(id -u)" -eq 0 ] || return 1
    case "$PREFIX/" in "$HOME"/*) return 1 ;; esac
}

install_binary() {
    header "Building and installing tlsfp"
    local usual_umask
    usual_umask="$(umask)"
    if is_for_everybody; then umask 022; fi
    # cargo install ignores Cargo.lock unless it is told not to
    cargo install --path "$CRATE" --root "$PREFIX" --target-dir "$TMP_DIR/target" --locked --force >&2
    umask "$usual_umask"
    ok "installed ${BINARY} -> ${CARGO_BIN_DIR}/${BINARY}"
}

on_user_path() {
    case ":$USER_PATH:" in *":$CARGO_BIN_DIR:"*) ;; *) return 1 ;; esac
}

is_new() { [ "$1" -ef "$CARGO_BIN_DIR/$BINARY" ]; }

last_copy() {
    local line copy=""
    while IFS= read -r line; do
        line="${line//\"/}"
        line="${line#export PATH=}"
        line="${line%:\$PATH}"
        line="${line/#\$HOME/$HOME}/$BINARY"
        if have "$line"; then copy="$line"; fi
    done
    printf '%s' "$copy"
}

folder_of_zshrc() {
    local answer
    answer="$(zsh -c 'printf "\n%s" "${ZDOTDIR:-$HOME}"' 2>/dev/null || printf '\n%s' "${ZDOTDIR:-$HOME}")"
    answer="${answer##*$'\n'}"
    absolute_or "$answer" "$HOME/$answer"
}

is_wired() {
    [ -e "$CONFIG_DIR/fish/conf.d/$BINARY.fish" ] || [ -n "$(grep -hsx 'export PATH="/.*:[$]PATH"' \
        "$HOME"/.{bashrc,bash_profile,bash_login,profile} "$ZSH_DIR"/.z{shrc,profile} | last_copy)" ]
}

add_to_path_in() {
    local line="export PATH=\"$CARGO_BIN_DIR:\$PATH\""
    if is_new "$(grep -sxE 'export PATH="?.*:[$]PATH"?' "$1" | last_copy)"; then return; fi
    if printf '\n%s\n' "$line" 2>/dev/null >> "$1"; then
        ok "added $CARGO_BIN_DIR to PATH in $1"
    else
        warn "cannot write to $1. Add this line to it yourself:  $line"
        NEW_SHELL="add that line and ${NEW_SHELL#add that line and }"
    fi
}

add_to_path_of_fish() {
    local folder="$CONFIG_DIR/fish/conf.d" line="set -gx PATH \"$CARGO_BIN_DIR\" \$PATH"
    if grep -qsxF "$line" "$folder/$BINARY.fish"; then return; fi
    if { mkdir -p "$folder" && printf '%s\n' "$line" > "$folder/$BINARY.fish"; } 2>/dev/null; then
        ok "added $CARGO_BIN_DIR to PATH in $folder/$BINARY.fish"
    else
        warn "cannot write to $folder/$BINARY.fish. Add this line to it yourself:  $line"
        NEW_SHELL="add that line and open a new one"
    fi
}

# How the user gets a shell that has read the files changed below.
NEW_SHELL="open a new one"
IS_LEFT_TO_THE_USER=0

wire_path() {
    export PATH="$CARGO_BIN_DIR:$PATH"
    ZSH_DIR="$(folder_of_zshrc)"
    if on_user_path; then
        ok "$CARGO_BIN_DIR already on the PATH of this terminal"
        if ! is_wired; then return; fi
    fi
    local login
    case "$(basename "${SHELL:-bash}")" in
        zsh)  add_to_path_in "$ZSH_DIR/.zshrc"
              add_to_path_in "$ZSH_DIR/.zprofile" ;;
        fish) add_to_path_of_fish ;;
        bash) # A terminal on Linux starts a bash that reads .bashrc and nothing
              # else. One on macOS and a login over ssh read the first of the
              # others, which often reads .bashrc in turn. Creating .bash_profile
              # would switch off the user's .bash_login or .profile.
              add_to_path_in "$HOME/.bashrc"
              for login in "$HOME/.bash_profile" "$HOME/.bash_login" "$HOME/.profile"; do
                  [ -f "$login" ] && break
              done
              add_to_path_in "$login" ;;
        sh|ash|dash|*ksh*)
              # What other shells read in a new terminal is up to each of them.
              # All of them read this at a login.
              NEW_SHELL="log in again"
              add_to_path_in "$HOME/.profile" ;;
        *)    IS_LEFT_TO_THE_USER=1 ;;
    esac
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
    stats="$("$BINARY" intel stats)"
    case "$stats" in *"$FOXIO_LIST_NAME"*) ;; *) return 1 ;; esac
}

seed_intel() {
    header "Seeding the intelligence database"
    info "loading the bundled feeds (abuse.ch SSLBL, salesforce/ja3, curated C2)"
    "$BINARY" intel seed >&2 \
        || die "cannot write to $DATA_DIR/$BINARY; give the folder back to your user or set XDG_DATA_HOME"
    ok "bundled feeds loaded"

    info "fetching FoxIO's list of fingerprints"
    local list="$TMP_DIR/$FOXIO_LIST_FILE" report
    if download_list "$list"; then
        if report="$("$BINARY" intel import "$list")"; then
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
    printf '%s%q live --db %q --intel %s' "$BECOME_ROOT" "$CARGO_BIN_DIR/$BINARY" "$DATA_DIR/$BINARY/intel.db" "$1"
}

grant_command() {
    printf '%s%q %s %q' "$BECOME_ROOT" "$1" "$CAPTURE_CAP" "$CARGO_BIN_DIR/$BINARY"
}

grant_live() {
    header "Enabling live capture"
    if [ "$OS" = "darwin" ]; then
        warn "macOS has no setcap; run live capture as root:"
        warn "  $(live_as_root en0)"
        return
    fi
    local bin="$CARGO_BIN_DIR/$BINARY" setcap
    if ! setcap="$(find_setcap)"; then
        info "installing setcap"
        if   have apt-get; then pkg_install libcap2-bin || true
        elif have zypper;  then pkg_install libcap-progs || true
        else                    pkg_install libcap || true; fi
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
caller_can_open() {
    if [ -n "$CALLER" ]; then case "$1" in "$HOME"/*) return 1 ;; esac; fi
}

path_hint() {
    local found hint installed="${GREEN}${BOLD}tlsfp is installed.${RESET} "
    found="$(PATH="$USER_PATH"; command -v "$BINARY" || true)"
    if is_new "$found" && is_new "${FOUND_BEFORE:-$found}"; then
        printf '\n%s\n\n' "  ${GREEN}${BOLD}tlsfp is ready.${RESET}" >&2
        return
    fi
    printf '\n' >&2
    if ! caller_can_open "$CARGO_BIN_DIR"; then
        warn "$BINARY is installed for $RUNS_AS only; to use it as $CALLER, run the installer again without $CALLED_WITH"
        installed=""
        hint="If a terminal of $RUNS_AS does not find it, run:"
    elif [ -n "$CALLER" ] && [ -z "$found" ]; then
        hint="If your terminal does not find it, run:"
    elif [ "$IS_LEFT_TO_THE_USER" -eq 1 ] && ! is_new "$found"; then
        printf '%s\n\n' "  ${installed}Add $CARGO_BIN_DIR to the front of the PATH in the settings of $(basename "$SHELL") yourself." >&2
        return
    elif [ -z "$found" ]; then
        hint="This terminal does not find it yet; ${NEW_SHELL}, or run:"
    elif ! is_new "$found"; then
        hint="This terminal still runs ${found}; ${NEW_SHELL}, and delete that file if it runs there too, or run:"
    else
        hint="This terminal may still run ${FOUND_BEFORE}; ${NEW_SHELL}, or run:"
    fi
    printf '%s\n%s\n\n' "  ${installed}${hint}" "    export PATH=\"$CARGO_BIN_DIR:\$PATH\"" >&2
}

next_steps() {
    path_hint
    if [ -n "$CALLER" ] && caller_can_open "$CARGO_BIN_DIR"; then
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
    if { [ "$(id -u)" -ne 0 ] || caller_can_open "$PWD"; } && (PATH="$USER_PATH"; have cargo && just --list >/dev/null 2>&1); then
        printf '%s\n' "  ${DIM}dev commands:${RESET}            ${CYAN}cd $(printf '%q' "$PWD") && just${RESET}" >&2
    fi
    if [ . -ef "$CLONE_DIR/$SUBDIR" ]; then
        printf '%s\n' "  ${DIM}source code:${RESET}             ${CLONE_DIR}, kept for the next update; you can delete it" >&2
    fi
    printf '%s\n' "  ${DIM}docs: https://github.com/${REPO_OWNER}/${REPO_NAME}${RESET}" >&2
}

main() {
    banner
    if [ -d "$CARGO_BIN_DIR/$BINARY" ]; then
        die "$CARGO_BIN_DIR/$BINARY is a folder; choose another directory with --prefix"
    fi
    if [ -e "$CARGO_BIN_DIR/$BINARY" ]; then info "existing install at $CARGO_BIN_DIR/$BINARY, updating"; fi

    make_tmp_dir
    local project
    project="$(resolve_project)"
    cd "$project"
    # In this order, because the cargo of rustup does not start on Alpine
    # without a library that comes with the compiler
    ensure_build_deps
    ensure_rust
    install_binary
    wire_path
    seed_intel
    if [ "$DO_LIVE" -eq 1 ]; then grant_live; fi

    header "Verify"
    ok "$("$CARGO_BIN_DIR/$BINARY" --version)"
    next_steps
}

# Piped from the web, the script is its own standard input. A package manager
# that asks a question would take the rest of it for the answer.
main </dev/null
