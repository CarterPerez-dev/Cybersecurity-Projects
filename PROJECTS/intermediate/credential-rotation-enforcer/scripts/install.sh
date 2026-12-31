#!/usr/bin/env bash
# ©AngelaMos | 2026
# install.sh
#
# One-shot installer for cre (Credential Rotation Enforcer). Goes from a fresh
# machine to `cre` on your PATH, whether run from a clone or piped from the web:
#
#   curl -fsSL https://angelamos.com/cre/install.sh | bash

set -euo pipefail
# With CDPATH set, cd prints where it went, which would end up in a path below
unset CDPATH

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
[ -n "${HOME:-}" ] || { unset HOME; export HOME=~; }
CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}"
CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}"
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
    if   have sudo; then SUDO="sudo"
    elif have doas; then SUDO="doas"; fi
fi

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

can_unpack() { have tar && have gzip; }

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
[ "$INSTALL_DIR" = / ] || INSTALL_DIR="${INSTALL_DIR%/}"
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
leave_the_home_that_sudo_kept CRYSTAL_CACHE_DIR SHARDS_CACHE_PATH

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
is_project() {
    [ -f "$1/shard.yml" ] && [ -f "$1/src/cre.cr" ]
}

clone_repo() {
    if git clone -c core.autocrlf=false --depth 1 --filter=blob:none --sparse --branch "$DEFAULT_BRANCH" --quiet "$REPO_URL" "$1" \
        && git -C "$1" sparse-checkout set "$SUBDIR" >&2; then
        return
    fi
    rm -rf "$1"
    git clone -c core.autocrlf=false --depth 1 --branch "$DEFAULT_BRANCH" --quiet "$REPO_URL" "$1"
}

# CONFIGURATION.md tells users to put their own policies into the clone
keep_policies() {
    local file
    for file in "$1"/*; do
        if [ ! -e "$file" ] || [ -e "$2/${file##*/}" ]; then continue; fi
        cp -Rp "$file" "$2/" || die "cannot copy your policy $file into the new clone"
    done
}

clone_at_hand() {
    local folder
    for folder in "$(cd "$(dirname "${BASH_SOURCE[0]:-.}")/.." && pwd)" "$PWD"; do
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
            keep_policies "$cache/$SUBDIR/policies" "$cache.part/$SUBDIR/policies"
            kept="$cache.$(date +%Y%m%d-%H%M%S)"
            mv "$cache" "$kept" || die "cannot rename $cache"
            warn "$cache is incomplete or was changed. It is kept as $kept, and a new clone takes its place"
        fi
        mv "$cache.part" "$cache"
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

has_crystal() {
    local current
    have shards && current="$(crystal_version)" && [ -n "$current" ] && at_least "$MIN_CRYSTAL" "$current"
}

fetch_crystal() {
    if [ "$OS" = darwin ]; then
        info "installing Crystal"
        (pkg_install crystal) || die "could not install Crystal; see https://crystal-lang.org/install/"
        return
    fi
    have curl || have wget || pkg_install curl ca-certificates || true
    can_unpack || pkg_install tar gzip || true
    can_unpack || die "could not install tar and gzip; install them then re-run"
    info "downloading Crystal ${CRYSTAL_VERSION} for this build only"
    download "${CRYSTAL_DOWNLOADS}/${CRYSTAL_ARCHIVE}" "$TMP_DIR/crystal.tar.gz" \
        || die "failed to download ${CRYSTAL_ARCHIVE} from github.com/crystal-lang/crystal"
    [ "$(sha256sum "$TMP_DIR/crystal.tar.gz" | cut -d' ' -f1)" = "$CRYSTAL_SHA256" ] \
        || die "${CRYSTAL_ARCHIVE} does not match its checksum"
    tar -C "$TMP_DIR" -xzf "$TMP_DIR/crystal.tar.gz" || die "failed to unpack Crystal"
    unset CC CRYSTAL_PATH CRYSTAL_LIBRARY_PATH CRYSTAL_OPTS SHARDS_OPTS SHARDS_OVERRIDE
    export PATH="$TMP_DIR/crystal-${CRYSTAL_VERSION}-1/bin:$PATH"
    # The archive brings libraries that only link against glibc, so Alpine has
    # to use its own
    if have apk; then export CRYSTAL_LIBRARY_PATH="/usr/lib"; fi
}

need_crystal() {
    if has_crystal; then ok "Crystal $(crystal_version)"; return; fi
    if have crystal && have shards; then
        warn "$(command -v crystal) is not Crystal ${MIN_CRYSTAL} or newer and cannot build this"
    fi
    fetch_crystal
    hash -r
    has_crystal || die "Crystal does not run on this machine"
    ok "Crystal $(crystal_version)"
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
    elif have zypper;  then # zlib-devel excludes the zlib-ng-compat-devel that may be there already
                            pkg_install gcc pkg-config sqlite3-devel libopenssl-devel 'pkgconfig(zlib)' gmp-devel
    elif have apk;     then pkg_install gcc musl-dev pkgconf sqlite-dev openssl-dev zlib-dev gmp-dev gc-dev pcre2-dev
    elif have brew;    then pkg_install sqlite; return
    else die "no known package manager; install a C compiler, pkg-config, and the headers of SQLite, OpenSSL, zlib, and GMP, then re-run"; fi || true
    links_libraries || die "cannot link SQLite, OpenSSL, zlib, and GMP; install their headers and pkg-config, then re-run"
}

# ============================================================================
# Build + install onto PATH
# ============================================================================
compile() {
    export SHARDS_CACHE_PATH="$TMP_DIR/shards" CRYSTAL_CACHE_DIR="$TMP_DIR/crystal"
    export SHARDS_INSTALL_PATH="$TMP_DIR/lib" SHARDS_BIN_PATH="$TMP_DIR"
    CRYSTAL_PATH="$SHARDS_INSTALL_PATH:$(crystal env CRYSTAL_PATH)"
    export CRYSTAL_PATH
    info "resolving shard dependencies"
    shards install --production >&2 || { warn "could not fetch the dependencies"; return 1; }
    info "compiling the release binary"
    shards build --production cre --release --no-debug --exclude-warnings="$SHARDS_INSTALL_PATH" >&2
}

build_from_source() {
    header "Building cre (release)"
    have git || { info "installing git, which shards fetches the dependencies with"; pkg_install git ca-certificates || true; }
    have git || die "could not install git; install it then re-run"
    if ! compile; then
        case "$OS $(command -v crystal)" in darwin*|*" $TMP_DIR/"*) die "the build failed" ;; esac
        warn "the build with your Crystal failed; trying again with one for this build only"
        rm -rf "$SHARDS_INSTALL_PATH" "$CRYSTAL_CACHE_DIR"
        fetch_crystal
        compile || die "the build failed"
    fi
    strip -s "$TMP_DIR/$BINARY" 2>/dev/null || true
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
    "$NEW_BINARY" version >/dev/null || die "the new ${BINARY} does not start, so it was not installed"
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
    for older in "$home/.local/bin/$BINARY" "$home/.$BINARY/bin/$BINARY"; do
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
# Main
# ============================================================================
main() {
    banner
    if [ -d "$INSTALL_DIR/$BINARY" ]; then
        die "$INSTALL_DIR/$BINARY is a folder; choose another directory with --prefix"
    fi
    if [ -e "$INSTALL_DIR/$BINARY" ]; then
        info "existing install at $INSTALL_DIR/$BINARY, updating"
    fi

    local project version policies compiler
    local -a folders=("$INSTALL_DIR" "$CACHE_DIR" "$CACHE_DIR/shards" "$CACHE_DIR/crystal")
    clone_at_hand >/dev/null || folders+=("$CACHE_DIR/$BINARY-src")
    need_our_folders "${folders[@]}"
    need_install_dir
    make_tmp_dir
    project="$(resolve_project)"
    cd "$project"
    need_crystal
    need_libraries
    build_from_source
    compiler="$(command -v crystal)"
    install_binary
    wire_path

    header "Verify"
    version="$("$INSTALL_DIR/$BINARY" version)" || die "$INSTALL_DIR/$BINARY does not run on this machine"
    ok "$BINARY $version"

    printf '\n%s\n\n' "  ${GREEN}${BOLD}cre is ready.${RESET}" >&2
    path_hint
    policies="put them in $(printf '%q' "$project/policies")
                       and run this installer again, they are compiled in"
    caller_can_open "$project" || policies="section 4 of CONFIGURATION.md in the docs"
    cat >&2 <<FOOTER
  ${DIM}zero-deps demo:${RESET}      ${CYAN}${BINARY} demo${RESET}
  ${DIM}every command:${RESET}       ${CYAN}${BINARY} --help${RESET}
  ${DIM}your own policies:${RESET}   ${policies}
FOOTER
    # An old just, such as the 1.21 of Ubuntu 24.04, cannot read every justfile.
    if caller_can_open "$project" \
        && [ "$(PATH="$START_PATH" command -v crystal)" -ef "$compiler" ] \
        && PATH="$START_PATH" just --list >/dev/null 2>&1; then
        printf '%s\n' "  ${DIM}dev commands:${RESET}        cd $(printf '%q' "$project") && just" >&2
    fi
    printf '\n%s\n' "  ${DIM}docs: https://github.com/${REPO_OWNER}/${REPO_NAME}/tree/${DEFAULT_BRANCH}/${SUBDIR}${RESET}" >&2
}

# In 'curl ... | bash' this script is stdin, and a program that reads stdin would swallow the lines
# that bash has not read yet. That is why everything runs in a function: bash has read all of it by
# then. stdin is closed, because nobody could answer a question there.
main </dev/null
