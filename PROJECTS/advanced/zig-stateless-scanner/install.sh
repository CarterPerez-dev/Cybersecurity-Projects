#!/usr/bin/env bash
# ©AngelaMos | 2026
# install.sh

set -euo pipefail
# With CDPATH set, cd prints where it went, which would end up in a path below
unset CDPATH

# --- config ---------------------------------------------------------------
REPO_OWNER="CarterPerez-dev"
REPO_NAME="Cybersecurity-Projects"
SUBDIR="PROJECTS/advanced/zig-stateless-scanner"
BINARY="zingela"
TAGLINE="stateless mass TCP/UDP scanner - single static Zig binary"
REPO_URL="https://github.com/${REPO_OWNER}/${REPO_NAME}.git"
DEFAULT_BRANCH="main"
ZIG_VER="0.17.1"
ZIG_SHA256_X86_64="3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a"
ZIG_SHA256_AARCH64="a1546d5646eb184437918d6635ca6b762a0e889eac09cef720ee7a1ed3fe7795"
DO_SETCAP=1

START_PATH="$PATH"
[ -n "${HOME:-}" ] || { unset HOME; export HOME=~; }
CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}"
CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}"
INSTALL_DIR="${ZINGELA_INSTALL_DIR:-$HOME/.local/bin}"
# Debian installs setcap into /usr/sbin, which is not on the PATH of ordinary users.
PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"

# --- colors (gated so `| bash`, logs and CI stay clean) -------------------
if [ -t 2 ] && [ -z "${NO_COLOR:-}" ]; then
    BOLD=$'\033[1m'; DIM=$'\033[2m'; RED=$'\033[31m'; GREEN=$'\033[32m'
    YELLOW=$'\033[33m'; VIOLET=$'\033[38;2;139;92;246m'; RESET=$'\033[0m'
else
    BOLD=""; DIM=""; RED=""; GREEN=""; YELLOW=""; VIOLET=""; RESET=""
fi

info() { printf '%s\n' "  ${VIOLET}+${RESET} $*" >&2; }
ok()   { printf '%s\n' "  ${GREEN}+${RESET} $*" >&2; }
warn() { printf '%s\n' "  ${YELLOW}!${RESET} $*" >&2; }
die()  { printf '%s\n' "  ${RED}x $*${RESET}" >&2; exit 1; }
header(){ printf '\n%s\n\n' "${BOLD}${VIOLET}--- $* ---${RESET}" >&2; }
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
    printf '%s' "${VIOLET}${BOLD}" >&2
    cat >&2 <<'ART'
    ____  _                 _
   |_  /(_) _ _   __ _  ___| | __ _
    / / | || ' \ / _` |/ -_) |/ _` |
   /___||_||_||_|\__, |\___|_|\__,_|
                 |___/
ART
    printf '%s\n' "${RESET}" >&2
    printf '%s\n' "  ${DIM}${TAGLINE}${RESET}" >&2
}

# --- privilege + package manager fan --------------------------------------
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

# --- args -----------------------------------------------------------------
usage() {
    cat >&2 <<USAGE
install.sh - install ${BINARY}

  ./install.sh [options]
  curl -fsSL https://angelamos.com/${BINARY}/install.sh | bash

options:
  --prefix DIR   install dir (default: ${INSTALL_DIR})
  --no-setcap    skip granting raw-socket capabilities; scan with --connect or as
                 root instead:  sudo "\$(command -v ${BINARY})" scan ...
  -h, --help     this help
USAGE
}
while [ $# -gt 0 ]; do
    case "$1" in
        --prefix) [ $# -ge 2 ] || die "--prefix needs a directory"
                  INSTALL_DIR="$2"; shift 2 ;;
        --prefix=*) INSTALL_DIR="${1#*=}"; shift ;;
        --no-setcap) DO_SETCAP=0; shift ;;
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
leave_the_home_that_sudo_kept ZIG_GLOBAL_CACHE_DIR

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

# --- OS / arch (Linux only: raw AF_PACKET + std.os.linux) -----------------
OS="$(uname -s)"; ARCH="$(uname -m)"
case "$OS" in
    Linux) ;;
    Darwin) die "${BINARY} is Linux-only (raw AF_PACKET / XDP). Run it in a Linux VM or WSL2." ;;
    MINGW*|MSYS*|CYGWIN*) die "${BINARY} is Linux-only. Use WSL2." ;;
    *) die "unsupported OS: $OS (${BINARY} is Linux-only)" ;;
esac
case "$ARCH" in
    x86_64|amd64) MUSL_ARCH="x86_64"; ZIG_SHA256="$ZIG_SHA256_X86_64" ;;
    aarch64|arm64) MUSL_ARCH="aarch64"; ZIG_SHA256="$ZIG_SHA256_AARCH64" ;;
    *) die "unsupported arch: $ARCH (${BINARY} builds for x86_64 and aarch64)" ;;
esac

# --- bootstrap: works in-clone OR piped from a domain ---------------------
is_project() {
    grep -qsx " *\.name = \.${BINARY},"$'\r*' "$1/build.zig.zon"
}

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
    for folder in "$(cd "$(dirname "${BASH_SOURCE[0]:-.}")" && pwd)" "$PWD" "$PWD/$SUBDIR"; do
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

# --- toolchain: Zig, auto-fetched unless a compatible one is installed ----
# Every 0.x release changes the language and its standard library, so only ZIG_VER itself or a
# later patch release of it builds this project.
can_build() {
    case "$1" in
        *-*) return 1 ;;
        "${ZIG_VER%.*}".*) [ "$(printf '%s\n' "$1" "$ZIG_VER" | sort -V | head -1)" = "$ZIG_VER" ] ;;
        *) return 1 ;;
    esac
}

ask_for_parts_of() {
    local user
    user="$(printf '%q' "$(id -un 2>/dev/null || true)")"
    die "parts of $1 belong to somebody else. Run this installer again after:  ${SUDO:-as root:} chown -R $user $(printf '%q' "$1")"
}

fetch_zig() {
    local zroot="zig-${MUSL_ARCH}-linux-${ZIG_VER}"
    local zdir="$CACHE_DIR/${BINARY}-zig"
    if [ ! -x "$zdir/$zroot/zig" ]; then
        info "downloading https://ziglang.org/download/${ZIG_VER}/${zroot}.tar.xz"
        download "https://ziglang.org/download/${ZIG_VER}/${zroot}.tar.xz" "$TMP_DIR/zig.tar.xz" \
            || die "could not download Zig ${ZIG_VER}"
        printf '%s  %s\n' "$ZIG_SHA256" "$TMP_DIR/zig.tar.xz" | sha256sum -c - >/dev/null 2>&1 \
            || die "the Zig download does not match its published checksum; not running it"
        have tar || pkg_install tar || true
        if ! tar -xf "$TMP_DIR/zig.tar.xz" -C "$TMP_DIR" 2>/dev/null; then
            info "installing xz to unpack Zig"
            if have apt-get; then pkg_install xz-utils; else pkg_install xz; fi || true
            tar -xf "$TMP_DIR/zig.tar.xz" -C "$TMP_DIR" || die "could not extract Zig (need tar + xz)"
        fi
        rm -rf "$zdir"
        mkdir "$zdir"
        mv "$TMP_DIR/$zroot" "$zdir/"
    fi
    { [ -w "$zdir" ] && can_write_all_of "$zdir/cache"; } || ask_for_parts_of "$zdir"
    unset ZIG_LIB_DIR ZIG_LIBC
    export PATH="$zdir/$zroot:$PATH" ZIG_GLOBAL_CACHE_DIR="$zdir/cache"
    have zig || die "zig still not on PATH after fetch"
    ok "zig $(zig version)"
}

need_toolchain() {
    if have zig; then
        local v; v="$(zig version 2>/dev/null | head -1)" || v=""
        if can_build "$v"; then ok "zig $v"; return; fi
        warn "zig ${v:-on this machine} cannot build ${BINARY}, which needs ${ZIG_VER%.*}.x from ${ZIG_VER} on; fetching a private ${ZIG_VER}"
    else
        info "zig not found; fetching ${ZIG_VER}"
    fi
    fetch_zig
}

is_for_everybody() {
    [ "$(id -u)" -eq 0 ] || return 1
    case "$INSTALL_DIR/" in "$HOME"/*) return 1 ;; esac
}

install_binary() {
    if is_for_everybody; then umask 022; fi
    { mkdir -p "$INSTALL_DIR" && NEW_BINARY="$INSTALL_DIR/$BINARY.part" \
        && install -m 0755 "$1" "$NEW_BINARY"; } \
        || die "cannot write to $INSTALL_DIR; choose another directory with --prefix"
    "$NEW_BINARY" --version >/dev/null || die "the new ${BINARY} does not start, so it was not installed"
    mv -f "$NEW_BINARY" "$INSTALL_DIR/$BINARY" || die "cannot replace $INSTALL_DIR/$BINARY"
}

build_from_source() {
    info "zig build --release=safe (compiling ${BINARY}; this can take a minute)"
    zig build --release=safe --cache-dir "$TMP_DIR/cache" --prefix "$TMP_DIR/out" >&2 && return
    case "$(command -v zig)" in "$CACHE_DIR/$BINARY-zig/"*) die "the build failed" ;; esac
    warn "the build with your Zig failed; trying again with a private ${ZIG_VER}"
    fetch_zig
    build_from_source
}

try_prebuilt() {
    have curl || have wget || (trap 'exit 130' INT; pkg_install curl ca-certificates) || true
    have curl || have wget || { warn "no curl or wget to download a release; will build from source"; return 1; }
    local tag asset url
    tag="$(download "https://api.github.com/repos/${REPO_OWNER}/${REPO_NAME}/releases" /dev/stdout 2>/dev/null \
          | grep '"tag_name":' | grep -o '"zingela-[^"]*"' | head -1 | tr -d '"')" || true
    [ -n "$tag" ] || { info "no published ${BINARY} release yet - building from source"; return 1; }
    asset="zingela-${MUSL_ARCH}-linux-musl"
    url="https://github.com/${REPO_OWNER}/${REPO_NAME}/releases/download/${tag}/${asset}"
    info "downloading prebuilt ${tag} (${asset})"
    download "$url" "$TMP_DIR/$BINARY" || { warn "no prebuilt ${asset} in ${tag}; building from source"; return 1; }
    install_binary "$TMP_DIR/$BINARY"
    ok "installed prebuilt ${tag} -> ${INSTALL_DIR}/${BINARY}"
}

# --- PATH wiring ----------------------------------------------------------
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

# --- raw-socket capabilities (so `zingela scan` needs no sudo) ------------
install_setcap() {
    info "installing setcap"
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

grant_caps() {
    local dest="$INSTALL_DIR/$BINARY" quoted by_hand
    quoted="$(printf '%q' "$dest")"
    by_hand="${SUDO:+$SUDO }setcap cap_net_raw,cap_net_admin=eip $quoted"
    if [ "$DO_SETCAP" -ne 1 ]; then
        warn "skipping setcap (--no-setcap). For raw scans, run as root:"
        warn "    $by_hand"
        return 0
    fi
    if ignores_capabilities "$dest"; then
        warn "$INSTALL_DIR is on a filesystem with the option nosuid, where capabilities have no effect"
        warn "for raw scans, run  ${SUDO:+$SUDO }$quoted scan  as root, or choose a directory elsewhere with --prefix, such as /usr/local/bin"
        return 0
    fi
    if ! have setcap && ! { (trap 'exit 130' INT; install_setcap) || true; hash -r; have setcap; }; then
        warn "could not install setcap. Install it with your package manager, then run as root:"
        warn "    $by_hand"
        warn "or scan unprivileged right now:  ${BINARY} scan --connect --target <cidr> --ports <list>"
        return 0
    fi
    if $SUDO setcap cap_net_raw,cap_net_admin=eip "$dest"; then
        # Where a program may not have them, as in most containers, the kernel
        # refuses to start one that asks.
        if "$dest" --version >/dev/null 2>&1; then
            ok "granted CAP_NET_RAW + CAP_NET_ADMIN - raw scans run WITHOUT sudo"
        else
            $SUDO setcap -r "$dest"
            warn "this system does not let programs have CAP_NET_RAW and CAP_NET_ADMIN, so raw scans will not run"
            warn "scan unprivileged:  ${BINARY} scan --connect --target <cidr> --ports <list>"
        fi
    else
        warn "could not setcap (needs root). Enable raw scans without sudo via:"
        warn "    $by_hand"
        warn "until then: run  ${SUDO:+$SUDO }$quoted scan  as root, or use  ${BINARY} scan --connect  (no caps needed)"
    fi
    return 0
}

# --- main -----------------------------------------------------------------
# main() runs only after bash has read the whole file, and `</dev/null`
# denies children the pipe, so `curl ... | bash` never stops early.
main() {
    banner
    if [ -d "$INSTALL_DIR/$BINARY" ]; then
        die "$INSTALL_DIR/$BINARY is a folder; choose another directory with --prefix"
    fi
    if [ -e "$INSTALL_DIR/$BINARY" ]; then
        info "existing install at $INSTALL_DIR/$BINARY, updating"
    fi

    local project version
    local -a folders=("$INSTALL_DIR" "$CACHE_DIR" "$CACHE_DIR/zig" "$CACHE_DIR/$BINARY-zig")
    clone_at_hand >/dev/null || folders+=("$CACHE_DIR/$BINARY-src")
    need_our_folders "${folders[@]}"
    need_install_dir
    make_tmp_dir
    if ! try_prebuilt; then
        header "Build from source"
        project="$(resolve_project)"
        cd "$project"
        need_toolchain
        build_from_source
        install_binary "$TMP_DIR/out/bin/${BINARY}"
        ok "built + installed ${INSTALL_DIR}/${BINARY}"
    fi

    wire_path
    trap : INT
    grant_caps

    header "Verify"
    version="$("$INSTALL_DIR/$BINARY" --version)" || die "${BINARY} does not start"
    ok "$version -> $INSTALL_DIR/$BINARY"

    printf '\n%s\n\n' "  ${GREEN}${BOLD}${BINARY} is ready.${RESET}" >&2
    path_hint
    cat >&2 <<FOOTER
  ${DIM}quick start:${RESET}
    ${VIOLET}${BINARY} --help${RESET}
    ${VIOLET}${BINARY} scan --target 192.0.2.0/24 --ports 80,443 --rate 20000${RESET}
    ${VIOLET}${BINARY} scan --connect --target 192.0.2.0/24 --ports 22${RESET}   ${DIM}works without capabilities${RESET}

  ${DIM}the example target 192.0.2.0/24 is a reserved documentation range that ${BINARY}
        refuses to scan; replace it with a range you are authorized to scan.${RESET}
  ${DIM}note: capabilities are cleared whenever the binary is replaced, so re-run this
        installer (or the setcap line) after every upgrade.${RESET}
  ${DIM}docs: https://github.com/${REPO_OWNER}/${REPO_NAME}/tree/${DEFAULT_BRANCH}/${SUBDIR}${RESET}
FOOTER
}

main </dev/null
