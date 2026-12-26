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
INSTALL_DIR="${HASHCRACKER_INSTALL_DIR:-$HOME/.local/bin}"
WORDLIST_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/hashcracker/wordlists"
DEMO_WORDLIST="$WORDLIST_DIR/10k-most-common.txt"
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

finish() {
    local status=$?
    if [ "$status" -ne 0 ]; then printf '%s\n' "${RED}x install failed${RESET}" >&2; fi
}
trap finish EXIT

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
} >&2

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

case "$(uname -s)" in
    Linux|Darwin) ;;
    MINGW*|MSYS*|CYGWIN*) die "Windows unsupported. Use WSL." ;;
    *) die "unsupported OS: $(uname -s)" ;;
esac

# ============================================================================
# Bootstrap
# ============================================================================
is_project() {
    [ -d "$1/wordlists" ] && grep -qsx "    ${BINARY}" "$1/CMakeLists.txt"
}

clone_repo() {
    if git clone --depth 1 --filter=blob:none --sparse --branch "$DEFAULT_BRANCH" --quiet "$REPO_URL" "$1" \
        && git -C "$1" sparse-checkout set "$SUBDIR" >&2; then
        return
    fi
    rm -rf "$1"
    git clone --depth 1 --branch "$DEFAULT_BRANCH" --quiet "$REPO_URL" "$1"
}

resolve_project() {
    local here
    here="$(dirname "${BASH_SOURCE[0]:-.}")"
    if is_project "$here"; then (cd "$here" && pwd); return; fi
    if is_project .; then pwd; return; fi

    have git || { warn "git missing, installing it"; pkg_install git ca-certificates; }
    have git || die "could not install git; install it then re-run"
    local cache="${XDG_CACHE_HOME:-$HOME/.cache}/${BINARY}-src"
    if [ -d "$cache/.git" ]; then
        info "updating cached clone at $cache"
        git -C "$cache" pull --ff-only --quiet 2>/dev/null || warn "pull failed; using existing clone"
    else
        info "cloning ${REPO_URL} (only ${SUBDIR})"
        clone_repo "$cache" || die "clone failed from ${REPO_URL}"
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
    for compiler in ${CXX:-c++ g++ g++-16 g++-15 g++-14}; do
        if compiles_generators "$compiler"; then export CXX="$compiler"; return; fi
    done
    return 1
}

has_libraries() {
    printf '#include <boost/program_options.hpp>\n#include <openssl/evp.h>\n' \
        | "$CXX" -std=c++23 -fsyntax-only -x c++ - 2>/dev/null
}

need_toolchain() {
    if ! choose_compiler || ! has_libraries || ! have cmake || ! have ninja; then
        info "installing a C++ compiler, CMake, Ninja, OpenSSL, and Boost"
        if   have apt-get; then pkg_install g++ cmake ninja-build libssl-dev libboost-program-options-dev
        elif have dnf;     then pkg_install gcc-c++ cmake ninja-build openssl-devel boost-devel
        elif have pacman;  then pkg_install gcc cmake ninja openssl boost boost-libs
        elif have zypper;  then pkg_install gcc-c++ cmake ninja libopenssl-devel libboost_program_options-devel
        elif have apk;     then pkg_install g++ cmake samurai openssl-dev boost-dev
        else                    pkg_install gcc cmake ninja openssl boost; fi
    fi
    if ! choose_compiler && have apt-get; then
        info "installing GCC 14 next to the older $(c++ --version | head -n 1)"
        pkg_install g++-14 || true
    fi
    choose_compiler || die "the code needs GCC 14 or newer; install it, then re-run with CXX=<its name>"
    ok "$("$CXX" --version | head -n 1)"
}

build_and_install() {
    header "Build"
    cmake --fresh --preset release >&2 || die "cannot configure the build"
    cmake --build build/release >&2 || die "the build failed"
    { mkdir -p "$INSTALL_DIR" && install -m 0755 "build/release/$BINARY" "$INSTALL_DIR/$BINARY"; } \
        || die "cannot write to $INSTALL_DIR; choose another directory with --prefix"
    strip -s "$INSTALL_DIR/$BINARY" 2>/dev/null || true
    ok "installed ${INSTALL_DIR}/${BINARY} ($(du -h "$INSTALL_DIR/$BINARY" | cut -f1))"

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
check_demo() {
    "$INSTALL_DIR/$BINARY" --hash "$DEMO_HASH" --wordlist "$DEMO_WORDLIST" 2>&1 \
        | grep "$DEMO_ANSWER" >/dev/null || die "self-check failed: ${BINARY} did not crack the demo hash"
    ok "self-check: cracked the demo hash"
}

main() {
    banner
    if have "$BINARY"; then
        info "existing install at $(command -v "$BINARY"), updating"
    fi

    local project
    project="$(resolve_project)"
    cd "$project"
    need_toolchain
    build_and_install
    wire_path

    header "Verify"
    check_demo

    printf '\n%s\n\n' "  ${GREEN}${BOLD}${BINARY} is ready.${RESET}" >&2
    path_hint
    cat >&2 <<FOOTER
  ${DIM}crack one now:${RESET}
    ${CYAN}${BINARY} --hash ${DEMO_HASH} --wordlist ${DEMO_WORDLIST}${RESET}

  ${DIM}with rules:${RESET}      ${CYAN}${BINARY} --hash <hash> --wordlist ${DEMO_WORDLIST} --rules${RESET}
  ${DIM}brute force:${RESET}     ${CYAN}${BINARY} --hash <hash> --bruteforce --charset lower,digits${RESET}
  ${DIM}every option:${RESET}    ${CYAN}${BINARY} --help${RESET}
FOOTER
    if have just; then
        printf '%s\n' "  ${DIM}dev commands:${RESET}    cd ${project} && just" >&2
    fi
    printf '\n%s\n' "  ${DIM}docs: https://github.com/${REPO_OWNER}/${REPO_NAME}/tree/${DEFAULT_BRANCH}/${SUBDIR}${RESET}" >&2
}

main </dev/null
