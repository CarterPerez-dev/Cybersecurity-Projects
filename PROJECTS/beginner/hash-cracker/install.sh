#!/usr/bin/env bash
# ©AngelaMos | 2026
# install.sh
#
# One-shot installer for hashcracker. Goes from a fresh machine to `hashcracker`
# on your PATH with the bundled wordlists installed, whether run from a clone or
# piped from the web:
#
#   curl -fsSL https://angelamos.com/hashcracker/install.sh | bash

set -euo pipefail
# With CDPATH set, cd prints where it went, which would end up in a path below
unset CDPATH

# ============================================================================
# Config
# ============================================================================
REPO_OWNER="CarterPerez-dev"
REPO_NAME="Cybersecurity-Projects"
SUBDIR="PROJECTS/beginner/hash-cracker"
BINARY="hashcracker"
TAGLINE="multithreaded hash cracker: dictionary, rules, brute force"
REPO_URL="https://github.com/${REPO_OWNER}/${REPO_NAME}.git"
DEFAULT_BRANCH="main"

START_PATH="$PATH"
SYSTEM_PATH="/usr/sbin:/usr/bin:/sbin:/bin"
TOOLS_OF_THE_USER_WORK=1
[ -n "${HOME:-}" ] || { unset HOME; export HOME=~; }
CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}"
CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}"
INSTALL_DIR="${HASHCRACKER_INSTALL_DIR:-$HOME/.local/bin}"
SHARED_WORDLIST_DIR="/usr/local/share/hashcracker/wordlists"
DEMO_HASH="5f4dcc3b5aa765d61d8327deb882cf99"
DEMO_ANSWER="password"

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

  _               _                          _
 | |__   __ _ ___| |__   ___ _ __ __ _  ___| | _____ _ __
 | '_ \ / _` / __| '_ \ / __| '__/ _` |/ __| |/ / _ \ '__|
 | | | | (_| \__ \ | | | (__| | | (_| | (__|   <  __/ |
 |_| |_|\__,_|___/_| |_|\___|_|  \__,_|\___|_|\_\___|_|
ART
    printf '%s\n' "${RESET}" >&2
    printf '%s\n' "  ${DIM}${TAGLINE}${RESET}" >&2
}

# ============================================================================
# Privilege + package-manager fan
# ============================================================================
SUDO=""
if [ "$(id -u)" -ne 0 ]; then
    if   have sudo; then SUDO="sudo"
    elif have doas; then SUDO="doas"; fi
fi

# Without the option, apt-get takes a name with + that it does not know for a
# pattern, and installs every package that matches
pkg_install() {
    if   have apt-get; then $SUDO apt-get update -y || warn "apt update had errors; continuing"
                            $SUDO apt-get install -y --no-install-recommends -o APT::Cmd::Pattern-Only=true "$@"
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
leave_the_home_that_sudo_kept XDG_DATA_HOME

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

case "$(uname -s)" in
    Linux) ;;
    Darwin) die "macOS is not supported: Apple's compiler lacks std::generator, and Homebrew's Boost does not link with GCC" ;;
    MINGW*|MSYS*|CYGWIN*) die "Windows unsupported. Use WSL." ;;
    *) die "unsupported OS: $(uname -s)" ;;
esac

# ============================================================================
# Bootstrap
# ============================================================================
is_project() {
    [ -d "$1/wordlists" ] && grep -qsx "    ${BINARY}"$'\r*' "$1/CMakeLists.txt"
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
# Toolchain + build from source
# ============================================================================
# The code needs std::generator, which GCC has had since version 14. Where that
# is not the default compiler, it goes by a name of its own.
compiles_generators() {
    printf '#include <generator>\n' | "$1" -std=c++23 -fsyntax-only -x c++ - 2>/dev/null
}

choose_compiler() {
    local compiler
    for compiler in ${CXX:-} c++ g++ g++-16 g++-15 g++-14; do
        if compiles_generators "$compiler"; then export CXX="$compiler"; return; fi
    done
    return 1
}

# Has to link, because most systems package the headers of Boost apart from its
# libraries
links_libraries() {
    printf '%s\n' '#include <boost/program_options.hpp>' '#include <openssl/evp.h>' \
        'int main() { boost::program_options::options_description all("all"); return EVP_md5() == nullptr; }' \
        | "$CXX" -std=c++23 -x c++ - -o "$TMP_DIR/check" -lboost_program_options -lcrypto 2>/dev/null
}

need_toolchain() {
    if ! choose_compiler || ! links_libraries || ! have cmake || ! have ninja; then
        info "installing a C++ compiler, CMake, Ninja, OpenSSL, and Boost"
        if   have apt-get; then pkg_install g++ cmake ninja-build libssl-dev libboost-program-options-dev
        elif have dnf;     then pkg_install gcc-c++ cmake ninja-build openssl-devel boost-devel
        elif have pacman;  then pkg_install gcc cmake ninja openssl boost boost-libs
        elif have zypper;  then pkg_install gcc-c++ cmake ninja libopenssl-devel libboost_program_options-devel
        elif have apk;     then pkg_install g++ cmake samurai openssl-dev boost-dev
        else                    pkg_install gcc cmake ninja openssl boost; fi || true
    fi
    if ! choose_compiler && have c++ && have apt-get; then
        info "installing GCC 14 next to the older $(c++ --version | head -n 1)"
        pkg_install g++-14 || true
    fi
    choose_compiler || die "the code needs GCC 14 or newer; install it, then re-run with CXX=<its name>"
    { links_libraries && have cmake && have ninja; } \
        || die "could not install CMake, Ninja, OpenSSL, and Boost's program_options; install them then re-run"
    ok "$("$CXX" --version | head -n 1)"
}

leave_the_settings_of_the_user() {
    local setting
    for setting in $(compgen -e); do
        case "$setting" in
            HOME|PATH|TERM|TMPDIR|ZDOTDIR|XDG_*|*_proxy|*_PROXY|SSL_CERT_*|CURL_CA_BUNDLE) ;;
            *) export -n "${setting?}" ;;
        esac
    done
}

# In the temporary folder, because what root builds in a clone keeps its user
# from building there again
build_from_source() {
    if cmake --fresh --preset release -B "$TMP_DIR/build" >&2 \
        && cmake --build "$TMP_DIR/build" >&2; then
        install -m 0755 "$TMP_DIR/build/$BINARY" "$TMP_DIR/$BINARY"
        strip -s "$TMP_DIR/$BINARY" 2>/dev/null || true
        return
    fi
    [ "$TOOLS_OF_THE_USER_WORK" -eq 1 ] || die "the build failed"
    warn "the build with your tools and settings failed; trying again with the packages of your system only"
    TOOLS_OF_THE_USER_WORK=0
    leave_the_settings_of_the_user
    unset CXX
    export PATH="$SYSTEM_PATH"
    need_toolchain
    build_from_source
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

WORDLIST_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/hashcracker/wordlists"
if is_for_everybody; then WORDLIST_DIR="$SHARED_WORDLIST_DIR"; fi
DEMO_WORDLIST="$WORDLIST_DIR/10k-most-common.txt"

install_wordlists() {
    { mkdir -p "$WORDLIST_DIR" && install -m 0644 wordlists/*.txt "$WORDLIST_DIR/"; } \
        || die "cannot write the wordlists to $WORDLIST_DIR"
    ok "installed the wordlists to ${WORDLIST_DIR}"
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
check_demo() {
    "$INSTALL_DIR/$BINARY" --hash "$DEMO_HASH" --wordlist "$DEMO_WORDLIST" 2>&1 \
        | grep "$DEMO_ANSWER" >/dev/null || die "self-check failed: ${BINARY} did not crack the demo hash"
    ok "self-check: cracked the demo hash"
}

main() {
    banner
    if [ -d "$INSTALL_DIR/$BINARY" ]; then
        die "$INSTALL_DIR/$BINARY is a folder; choose another directory with --prefix"
    fi
    if [ -e "$INSTALL_DIR/$BINARY" ]; then
        info "existing install at $INSTALL_DIR/$BINARY, updating"
    fi

    local project wordlist
    local -a folders=("$INSTALL_DIR" "$CACHE_DIR" "$WORDLIST_DIR")
    clone_at_hand >/dev/null || folders+=("$CACHE_DIR/$BINARY-src")
    need_our_folders "${folders[@]}"
    need_install_dir
    make_tmp_dir
    project="$(resolve_project)"
    cd "$project"
    header "Build"
    need_toolchain
    build_from_source
    install_binary
    install_wordlists
    wire_path

    header "Verify"
    check_demo

    printf '\n%s\n\n' "  ${GREEN}${BOLD}${BINARY} is ready.${RESET}" >&2
    path_hint
    wordlist="$(printf '%q' "$DEMO_WORDLIST")"
    cat >&2 <<FOOTER
  ${DIM}crack one now:${RESET}
    ${CYAN}${BINARY} --hash ${DEMO_HASH} --wordlist ${wordlist}${RESET}

  ${DIM}with rules:${RESET}      ${CYAN}${BINARY} --hash <hash> --wordlist ${wordlist} --rules${RESET}
  ${DIM}brute force:${RESET}     ${CYAN}${BINARY} --hash <hash> --bruteforce --charset lower,digits${RESET}
  ${DIM}every option:${RESET}    ${CYAN}${BINARY} --help${RESET}
FOOTER
    # An old just, such as the 1.21 of Ubuntu 24.04, cannot read every justfile.
    if caller_can_open "$project" && [ "$TOOLS_OF_THE_USER_WORK" -eq 1 ] && just --list >/dev/null 2>&1; then
        printf '%s\n' "  ${DIM}dev commands:${RESET}    cd $(printf '%q' "$project") && just" >&2
    fi
    printf '\n%s\n' "  ${DIM}docs: https://github.com/${REPO_OWNER}/${REPO_NAME}/tree/${DEFAULT_BRANCH}/${SUBDIR}${RESET}" >&2
}

main </dev/null
