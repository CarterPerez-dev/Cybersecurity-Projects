#!/usr/bin/env bash
# ©AngelaMos | 2026
# install.sh
#
# One-shot installer for dlp-scan. Takes a fresh machine to `dlp-scan` runnable
# by its bare name, with zero further steps, whether run from a clone or piped
# from a domain via curl. uv brings the Python it needs, and the dependencies get
# the versions from uv.lock.

set -euo pipefail

# ============================================================================
# CONFIG
# ============================================================================
REPO_OWNER="CarterPerez-dev"
REPO_NAME="Cybersecurity-Projects"
BINARY="dlp-scan"
PACKAGE="dlp-scanner"
SUBDIR="PROJECTS/intermediate/dlp-scanner"
TAGLINE="Find sensitive data in files, databases and network captures."
REPO_URL="https://github.com/${REPO_OWNER}/${REPO_NAME}.git"
INSTALL_DIR="${DLP_SCAN_INSTALL_DIR:-$HOME/.local/bin}"
START_PATH="$PATH"
DEFAULT_BRANCH="main"
# The newest Python that every locked dependency has a finished build for. With
# a newer one, uv would try to compile pyarrow.
PYTHON="3.14"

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
   │    d l p - s c a n    │
   ╰───────────────────────╯
ART
    printf '%s\n' "${RESET}" >&2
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
is_project() { grep -qx "name = \"${PACKAGE}\"" "$1/pyproject.toml" 2>/dev/null; }

resolve_project() {
    local here
    here="$(dirname "${BASH_SOURCE[0]:-.}")"
    if is_project "$here"; then (cd "$here" && pwd); return; fi

    have git || { warn "git missing, installing it"; pkg_install git ca-certificates >&2; }
    have git || die "could not install git; install it then re-run"
    local cache="${XDG_CACHE_HOME:-$HOME/.cache}/${BINARY}"
    if [ -d "$cache/.git" ]; then
        info "updating cached clone at $cache"
        git -C "$cache" pull --ff-only --quiet 2>/dev/null || warn "pull failed; using existing clone"
    else
        info "fetching ${SUBDIR} from ${REPO_URL}"
        git clone --depth 1 --filter=blob:none --sparse --branch "$DEFAULT_BRANCH" --quiet \
            "$REPO_URL" "$cache" || die "clone failed from ${REPO_URL}"
    fi
    git -C "$cache" sparse-checkout set "$SUBDIR" || die "could not check out ${SUBDIR}"
    is_project "$cache/$SUBDIR" || die "${REPO_URL} has no ${SUBDIR}"
    printf '%s\n' "$cache/$SUBDIR"
}

# ============================================================================
# Toolchain (uv) + install
# ============================================================================
need_toolchain() {
    if ! have uv; then
        have curl || have wget || pkg_install curl ca-certificates >&2
        info "installing uv"
        if have curl; then curl -LsSf https://astral.sh/uv/install.sh | sh >&2
        else wget -qO- https://astral.sh/uv/install.sh | sh >&2; fi
        export PATH="$HOME/.local/bin:$PATH"
    fi
    have uv || die "uv install failed; see https://docs.astral.sh/uv/"
    ok "$(uv --version)"
}

install_tool() {
    local project="$1"
    info "installing ${BINARY} from ${project}"
    uv export --project "$project" --frozen --no-dev --no-emit-project --no-hashes \
        --quiet --color never > "$TMP_DIR/locked.txt" || die "uv cannot read ${project}/uv.lock"
    mkdir -p "$INSTALL_DIR"
    UV_TOOL_BIN_DIR="$INSTALL_DIR" uv tool install --force --python "$PYTHON" \
        --reinstall-package "$PACKAGE" --constraints "$TMP_DIR/locked.txt" "$project" >&2 \
        || die "uv could not install ${BINARY}"
    ok "installed ${INSTALL_DIR}/${BINARY}"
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
# Self-check
# ============================================================================
check_scan() {
    # A config of its own, because one in the home directory can turn rules off
    printf 'output:\n  format: json\n' > "$TMP_DIR/config.yml"
    printf 'ssn: 456-78-9012\n' > "$TMP_DIR/sample.txt"
    "$INSTALL_DIR/$BINARY" -c "$TMP_DIR/config.yml" file "$TMP_DIR/sample.txt" \
        > "$TMP_DIR/report.json" || die "self-check failed: ${BINARY} cannot scan a file"
    grep -q '"rule_id": "PII_SSN"' "$TMP_DIR/report.json" \
        || die "self-check failed: the scan missed the SSN in a sample file"
    ok "self-check: found the SSN in a sample file"
}

# ============================================================================
# Main
# ============================================================================
main() {
    banner
    if have "$BINARY"; then
        info "existing install at $(command -v "$BINARY"), updating"
    fi

    TMP_DIR="$(mktemp -d)"
    local project
    project="$(resolve_project)"
    need_toolchain
    install_tool "$project"
    wire_path

    header "Verify"
    check_scan

    printf '\n%s\n\n' "  ${GREEN}${BOLD}${BINARY} is ready.${RESET}" >&2
    path_hint
    if have just; then
        printf '%s\n' "  ${DIM}dev commands:${RESET}  cd ${project} && just" >&2
    fi
    cat >&2 <<FOOTER
  ${DIM}quick start:${RESET}
    ${CYAN}${BINARY} file ./data${RESET}                    a file or a folder
    ${CYAN}${BINARY} db sqlite:///path/to/app.db${RESET}    a database
    ${CYAN}${BINARY} network ./capture.pcap${RESET}         a network capture
    ${CYAN}${BINARY} --help${RESET}                         everything else

  ${DIM}docs: https://github.com/${REPO_OWNER}/${REPO_NAME}/tree/${DEFAULT_BRANCH}/${SUBDIR}${RESET}
FOOTER
}

main "$@" </dev/null
