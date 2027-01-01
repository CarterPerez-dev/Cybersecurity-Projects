#!/usr/bin/env bash
# ©AngelaMos | 2026
# uninstall.sh
#
# Mirror of install.sh: removes zingela, the clones, and the lines for the PATH
#
# It has to read every file that wire_path in install.sh writes to. It stops
# before anything is deleted when zingela is somewhere else, because this script
# may lie in the clone itself and could not be run again.

set -euo pipefail

BINARY="zingela"
[ -n "${HOME:-}" ] || { unset HOME; export HOME=~; }
INSTALL_DIR="${ZINGELA_INSTALL_DIR:-$HOME/.local/bin}"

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

usage() {
    cat >&2 <<USAGE
uninstall.sh - remove ${BINARY}

  ./uninstall.sh [--prefix DIR]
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
    \~|\~/*) INSTALL_DIR="$HOME${INSTALL_DIR#\~}" ;;
    *)       INSTALL_DIR="$PWD/$INSTALL_DIR" ;;
esac
[ "$INSTALL_DIR" = / ] || INSTALL_DIR="${INSTALL_DIR%/}"

is_ours() {
    local folder="$1"
    until [ -e "$folder" ]; do folder="$(dirname "$folder")"; done
    [ -O "$folder" ]
}

leave_the_folders_that_sudo_kept() {
    local folder
    if [ "$(id -u)" -ne 0 ] && [ -z "${SUDO_USER:-${DOAS_USER:-}}" ]; then return; fi
    for folder in "$@"; do
        is_ours "${!folder:-$HOME}" || unset "$folder"
    done
}
leave_the_folders_that_sudo_kept XDG_CACHE_HOME XDG_CONFIG_HOME ZDOTDIR
CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}"
CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}"

folder_of_zshrc() {
    local answer
    answer="$(zsh -c 'printf "\n%s" "${ZDOTDIR:-$HOME}"' 2>/dev/null || printf '\n%s' "${ZDOTDIR:-$HOME}")"
    printf '%s\n' "${answer##*$'\n'}"
}

lines_for_path() {
    local folder forms=()
    for folder in "$INSTALL_DIR" "$INSTALL_DIR/"; do
        forms+=(-e "export PATH=\"$folder:\$PATH\""
                -e "contains -- \"$folder\" \$PATH; or set -gx PATH \"$folder\" \$PATH"
                -e "fish_add_path \"$folder\"" -e "fish_add_path $folder")
    done
    grep -HsxF "${forms[@]}" \
        "$HOME/.bashrc" "$HOME/.bash_profile" "$HOME/.bash_login" "$HOME/.profile" \
        "$(folder_of_zshrc)/.zshrc" "$CONFIG_DIR/fish/conf.d/$BINARY.fish" || true
}

name_path_lines() {
    local lines
    lines="$(lines_for_path)"
    if [ -z "$lines" ]; then return; fi
    warn "$INSTALL_DIR is still on your PATH. If nothing else needs it there, delete:"
    printf '      %s\n' "${DIM}${lines//$'\n'/$'\n'      }${RESET}" >&2
    case "$lines" in
        *fish_add_path*)
            warn "fish remembers the folder as well. After that, run this in fish:"
            printf '      %s\n' "${DIM}set -e fish_user_paths[(contains -i \"$INSTALL_DIR\" \$fish_user_paths)]${RESET}" >&2 ;;
    esac
}

say_how_it_ended() {
    local removed=$1 found again user caller="${SUDO_USER:-}" tool=sudo
    user="$(id -un 2>/dev/null || true)"
    if [ -z "$caller" ]; then caller="${DOAS_USER:-$user}" tool=doas; fi
    found="$(command -v "$BINARY" || true)"
    again="run this again with --prefix $(printf '%q' "${found%/*}")"
    if [ "$removed" -eq 1 ]; then
        if [ -n "$found" ]; then warn "typing $BINARY still runs $found; to remove that one too, $again"; fi
        printf '\n%s\n\n' "  ${GREEN}${BOLD}${BINARY} removed.${RESET}" >&2
    elif [ "$caller" != "$user" ]; then
        die "$user has no $BINARY there; to remove the one of $caller, run this again without $tool"
    else
        info "there is no $BINARY to remove; if you put it into another folder with --prefix, delete that one file"
    fi
}

stop_where_it_is_somewhere_else() {
    local found
    found="$(command -v "$BINARY" || true)"
    if [ -z "$found" ] || [ -f "$INSTALL_DIR/$BINARY" ]; then return; fi
    die "$BINARY is in ${found%/*}; to remove it, run this again with --prefix $(printf '%q' "${found%/*}")"
}

main() {
    printf '\n%s\n\n' "${BOLD}${VIOLET}--- removing ${BINARY} ---${RESET}" >&2
    stop_where_it_is_somewhere_else

    local dest="$INSTALL_DIR/$BINARY" removed=0 folder
    if [ -f "$dest" ]; then
        rm -f "$dest" "$dest.part" || die "cannot remove $dest; run this again as the user who installed it"
        ok "removed $dest"
        removed=1
    else
        info "no binary at $dest"
    fi

    for folder in "$CACHE_DIR/$BINARY-src" "$CACHE_DIR/$BINARY-src.part" \
        "$CACHE_DIR/$BINARY-zig" "$CACHE_DIR/$BINARY-build."*; do
        if [ ! -d "$folder" ]; then continue; fi
        if rm -rf "$folder" 2>/dev/null; then
            ok "removed cache $folder"
        else
            warn "cannot remove all of $folder, because files of somebody else are in it. As root, run:  rm -rf $(printf '%q' "$folder")"
        fi
    done
    for folder in "$CACHE_DIR/$BINARY-src".[0-9]*; do
        if [ -d "$folder" ]; then warn "kept $folder, which may hold your own work"; fi
    done

    name_path_lines
    say_how_it_ended "$removed"
}

main </dev/null
