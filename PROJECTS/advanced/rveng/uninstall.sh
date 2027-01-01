#!/usr/bin/env bash
# ©AngelaMos | 2026
# uninstall.sh
#
# Mirror of install.sh: stop rveng, remove its containers, images, and volumes,
# and delete the cached clone the installer made. Leaves Docker itself alone.

set -euo pipefail
# With CDPATH set, cd prints where it went, which would end up in a path below
unset CDPATH

[ -n "${HOME:-}" ] || { unset HOME; export HOME=~; }
CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}"
case "$CACHE_DIR" in /*) ;; *) CACHE_DIR="$PWD/$CACHE_DIR" ;; esac
SUBDIR="PROJECTS/advanced/rveng"

# Any of these, set in the user's shell, can point compose at another project
unset COMPOSE_ENV_FILES COMPOSE_FILE COMPOSE_PROJECT_NAME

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
have() { command -v "$1" >/dev/null 2>&1; }

usage() {
    cat >&2 <<USAGE
uninstall.sh - remove rveng

  ./uninstall.sh

It deletes the containers, the images that were built for them, the volumes
with your progress, and the clone that install.sh made in ${CACHE_DIR}.
Docker itself stays.

options:
  -h, --help     this help
USAGE
}
while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help) usage; exit 0 ;;
        *) die "unknown option: $1 (try --help)" ;;
    esac
done

SUDO=""
if [ "$(id -u)" -ne 0 ]; then
    if   have sudo; then SUDO="sudo"
    elif have doas; then SUDO="doas"; fi
fi

# down -v deletes the volumes of whatever project the name in compose.yml says
is_project() { grep -qsx "name: rveng"$'\r*' "$1/compose.yml"; }

CACHES=("$CACHE_DIR")

look_into() {
    local cache
    for cache in "${CACHES[@]}"; do
        if [ "$cache" = "$1" ]; then return; fi
    done
    CACHES+=("$1")
}
look_into "$HOME/.cache"
look_into "$HOME/rveng-cache"

find_project() {
    local dir
    for dir in "$PWD" "$(dirname "${BASH_SOURCE[0]:-.}")" "${CACHES[@]/%//rveng-src/$SUBDIR}"; do
        if is_project "$dir"; then (cd "$dir" && pwd); return; fi
    done
    return 1
}

DOCKER_SUDO=""

reach_docker() {
    local answer
    if answer="$(docker info 2>&1)"; then return; fi
    if [ -z "$SUDO" ] || [[ "$answer" != *"permission denied"* ]]; then return 1; fi
    warn "this user may not use the Docker socket; running docker through $SUDO"
    $SUDO docker info >/dev/null 2>&1 || return 1
    DOCKER_SUDO="$SUDO"
}

remove_stacks() {
    local project file
    project="$(find_project)" \
        || die "rveng is neither here nor in $CACHE_DIR/rveng-src; run this from the folder it was started from"
    case "$project" in
        */.cache/rveng-src/"$SUBDIR"|*/rveng-cache/rveng-src/"$SUBDIR")
            CACHE_DIR="${project%/rveng-src/"$SUBDIR"}"
            look_into "$CACHE_DIR" ;;
    esac
    reach_docker \
        || die "Docker cannot be reached, so nothing was removed; make sure 'docker info' works and re-run, or delete $CACHE_DIR/rveng-src by hand if Docker was uninstalled"
    info "removing the stacks of $project"
    cd "$project"
    for file in compose.yml dev.compose.yml; do
        $DOCKER_SUDO docker compose -f - down -v --rmi local --remove-orphans < "$file" \
            || die "could not remove the stack of $file; the clone was kept so this can be run again"
    done
    ok "containers, images, and volumes removed"
}

main() {
    printf '\n%s\n\n' "${BOLD}${CYAN}--- removing rveng ---${RESET}" >&2

    remove_stacks

    local cache folder
    for cache in "${CACHES[@]}"; do
        for folder in "$cache/rveng-src" "$cache/rveng-src.part" "$cache/rveng-build."*; do
            if [ -d "$folder" ]; then
                rm -rf "$folder"
                ok "removed $folder"
            fi
        done
        for folder in "$cache/rveng-src".[0-9]*; do
            if [ -d "$folder" ]; then warn "kept $folder, which may hold your own work"; fi
        done
        case "$cache" in */rveng-cache) rmdir "$cache" 2>/dev/null || true ;; esac
    done

    printf '\n%s\n\n' "  ${GREEN}${BOLD}rveng removed.${RESET}" >&2
    printf '%s\n' "  ${DIM}Docker itself was left installed.${RESET}" >&2
}

main </dev/null
