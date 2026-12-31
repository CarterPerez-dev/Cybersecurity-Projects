#!/usr/bin/env bash
# ©AngelaMos | 2026
# install.sh
#
# One-shot installer for rveng, a self-hosted reverse-engineering learning
# platform. Takes a fresh machine to the app built, running, and reachable in a
# browser, with zero further steps, whether run from a clone or piped from a
# domain via curl. rveng is a Docker service, so the deliverable is the running
# app, not a binary on PATH.

set -euo pipefail
# With CDPATH set, cd prints where it went, which would end up in a path below
unset CDPATH

# ============================================================================
# CONFIG
# ============================================================================
REPO_OWNER="CarterPerez-dev"
REPO_NAME="Cybersecurity-Projects"
BINARY="rveng"
SUBDIR="PROJECTS/advanced/rveng"
TAGLINE="interactive reverse-engineering learning platform"
REPO_URL="https://github.com/${REPO_OWNER}/${REPO_NAME}.git"
DEFAULT_BRANCH="main"
DOCKER_SOURCES="/etc/apt/sources.list.d/docker.* /etc/yum.repos.d/docker-ce.repo"
[ -n "${HOME:-}" ] || { unset HOME; export HOME=~; }
CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}"
HOST_PORT="${RVENG_PORT:-8790}"

# Any of these, set in the user's shell, can point compose at another project
unset COMPOSE_ENV_FILES COMPOSE_FILE COMPOSE_PROJECT_NAME

# ============================================================================
# Colors  — gated so `| bash`, logs, and CI stay clean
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

# An ERR trap would not do: bash skips it inside functions, and set -E makes it
# fire on runs that recover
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
   _ __ __   __ ___  _ __    __ _
  | '__/ \ / // -_)| '_ \  / _` |
  |_|  \_/\_/ \___||_.__/  \__, |
                           |___/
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

# ============================================================================
# Args
# ============================================================================
usage() {
    cat >&2 <<USAGE
install.sh — build and run rveng

  ./install.sh [options]
  curl -fsSL https://angelamos.com/rveng/install.sh | bash

options:
  --port PORT    host port to serve on (default: ${HOST_PORT})
  -h, --help     this help

env:
  RVENG_PORT     same as --port
USAGE
}
while [ $# -gt 0 ]; do
    case "$1" in
        --port) [ $# -ge 2 ] || die "--port needs a value"; HOST_PORT="$2"; shift 2 ;;
        --port=*) HOST_PORT="${1#*=}"; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown option: $1 (try --help)" ;;
    esac
done
case "$HOST_PORT" in ""|*[!0-9]*) die "the port has to be a number" ;; esac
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

leave_what_sudo_kept() {
    local caller="${SUDO_USER:-}" tool=sudo folder
    if [ -z "$caller" ]; then caller="${DOAS_USER:-}" tool=doas; fi
    if [ -n "$caller" ]; then
        [ -O "$HOME" ] \
            || die "run this as $caller, without $tool; it asks for the rights of root where it needs them"
    elif [ "$(id -u)" -ne 0 ]; then
        return
    fi
    for folder in XDG_CACHE_HOME DOCKER_CONFIG BUILDX_CONFIG; do
        is_ours "${!folder:-$HOME}" || unset "$folder"
    done
    CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}"
}
leave_what_sudo_kept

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

# ============================================================================
# OS
# ============================================================================
OS="$(uname -s)"
case "$OS" in
    Linux) OS="linux" ;;
    Darwin) OS="darwin" ;;
    MINGW*|MSYS*|CYGWIN*) die "Windows unsupported. Use WSL2 with Docker." ;;
    *) die "unsupported OS: $OS" ;;
esac

# ============================================================================
# Bootstrap  — works in-clone OR piped from a domain
# ============================================================================
# The name is what compose acts on, so it is the one thing that has to match
is_project() { grep -qsx "name: rveng"$'\r*' "$1/compose.yml"; }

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

# Prints the project folder, so everything it calls has to stay off stdout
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
# Docker  — the only real dependency; install it if missing
# ============================================================================
DOCKER_SUDO=""
DOCKER_FOLDER="${DOCKER_CONFIG:-$HOME/.docker}"

docker_state() {
    local answer
    if answer="$(docker info 2>&1)"; then echo ready; return; fi
    case "$answer" in
        *"permission denied"*) echo denied ;;
        *) echo stopped ;;
    esac
}

docker_is_from_snap() {
    case "$(command -v docker || true)" in */snap/*) ;; *) return 1 ;; esac
}

use_a_cache_that_docker_can_open() {
    docker_is_from_snap || return 0
    case "$CACHE_DIR" in "$HOME"/[!.]*) return ;; esac
    CACHE_DIR="$HOME/$BINARY-cache"
    info "Docker from snap cannot open hidden folders, so the clone goes into $CACHE_DIR"
}

docker_folder_with_files_of_others() {
    case "$DOCKER_FOLDER" in "$HOME"/*) ;; *) return ;; esac
    if [ -n "$(find "$DOCKER_FOLDER" ! -user "$(id -u)" 2>/dev/null | head -n 1)" ]; then
        printf ' %q' "$DOCKER_FOLDER"
    fi
}

blame_files_of_others() {
    local folder="" user
    if [ -z "$DOCKER_SUDO" ] && [ "$(id -u)" -ne 0 ]; then folder="$(docker_folder_with_files_of_others)"; fi
    if [ -z "$folder" ]; then return; fi
    user="$(printf '%q' "$(id -un 2>/dev/null || true)")"
    die "rveng could not be built and started; parts of your home belong to somebody else. Run this installer again after:  ${SUDO:-as root:} chown -R $user$folder"
}

blame_podman() {
    case "$(docker --version 2>/dev/null)" in
        podman*) die "docker is podman on this machine, and rveng does not start with it. Remove the package podman-docker, then re-run to get Docker itself" ;;
    esac
}

# Only systemd reports back once the daemon answers
start_docker() {
    info "starting the Docker daemon"
    if   docker_is_from_snap; then $SUDO snap start docker >&2 || return 0
    elif have systemctl;  then $SUDO systemctl start docker 2>/dev/null || return 0
    elif have rc-service; then $SUDO rc-service docker start >&2 || return 0
    else return 0; fi
    for _ in $(seq 1 15); do
        if [ "$(docker_state)" != stopped ]; then return 0; fi
        sleep 1
    done
}

ensure_docker() {
    local state
    if ! have docker; then
        if [ "$OS" = "darwin" ]; then
            die "Docker not found. Install Docker Desktop for Mac, then re-run."
        fi
        install_docker
    fi
    state="$(docker_state)"
    if [ "$state" = stopped ]; then
        start_docker
        state="$(docker_state)"
    fi
    if [ "$state" = denied ] && [ -n "$SUDO" ]; then
        warn "this user may not use the Docker socket; running docker through $SUDO"
        if $SUDO docker info >/dev/null 2>&1; then DOCKER_SUDO="$SUDO"; state=ready; fi
    fi
    case "$state" in
        denied) die "this user may not use the Docker socket; join the docker group, log in again and re-run" ;;
        stopped) blame_podman
                 die "Docker is installed but the daemon is not running; start it and re-run" ;;
    esac
    if ! compose version >/dev/null 2>&1; then
        [ -n "$DOCKER_SUDO" ] || need_our_folders "$DOCKER_FOLDER"
        info "installing the Docker Compose plugin"
        if ! install_compose; then
            blame_podman
            die "install the Docker Compose v2 plugin as https://docs.docker.com/compose/install/linux/ says, and a current buildx from https://github.com/docker/buildx, then re-run"
        fi
    fi
    ok "docker $(docker --version | awk '{print $3}' | tr -d ,)"
}

# The name of the plugin depends on who packages it: Docker, Ubuntu, Alpine, or
# one of the others. On Ubuntu, docker-compose is version 1, so it comes last
install_compose() {
    local name answer="" names="docker-compose"
    if   have apt-get; then names="docker-compose-plugin docker-compose-v2 docker-compose"
    elif have dnf;     then names="docker-compose-plugin docker-compose"
    elif have apk;     then names="docker-cli-compose"; fi
    for name in $names; do
        answer="$(trap 'exit 130' INT; pkg_install "$name" 2>&1)" || true
        if compose version >/dev/null 2>&1; then return 0; fi
    done
    printf '%s\n' "$answer" >&2
    return 1
}

install_docker() {
    if ! have apt-get && ! have dnf && { have pacman || have zypper || have apk; }; then
        install_docker_packages
    else
        info "installing Docker via get.docker.com"
        run_docker_script || install_docker_packages
    fi
    if   have systemctl; then $SUDO systemctl enable docker >/dev/null 2>&1 || true
    elif have rc-update; then $SUDO rc-update add docker default >/dev/null 2>&1 || true; fi
    if [ -n "$SUDO" ]; then
        local PATH="$PATH:/usr/sbin:/sbin"
        $SUDO usermod -aG docker "$(id -un)" 2>/dev/null \
            || $SUDO addgroup "$(id -un)" docker 2>/dev/null || true
    fi
}

run_docker_script() {
    local script="$TMP_DIR/get-docker.sh" source
    have curl || have wget || return 1
    download https://get.docker.com "$script" || return 1
    if $SUDO sh "$script" || have docker; then return; fi
    for source in $DOCKER_SOURCES; do
        if [ "$source" -nt "$script" ]; then $SUDO rm -f "$source"; fi
    done
    return 1
}

apt_has_compose_2() {
    $SUDO apt-get update -y >&2 || warn "apt update had errors; continuing"
    LC_ALL=C apt-cache policy docker-compose-v2 docker-compose \
        | grep -E '^ +Candidate: ([0-9]+:)?([2-9]|[1-9][0-9])' >/dev/null
}

install_docker_packages() {
    info "installing Docker from the packages of this distribution"
    if   have apt-get; then apt_has_compose_2 && { pkg_install docker.io docker-cli || pkg_install docker.io; }
    elif have dnf;     then pkg_install moby-engine || { dnf -q list docker >&2 && pkg_install docker; }
    elif have apk;     then pkg_install docker docker-cli-compose
    else                    pkg_install docker docker-buildx docker-compose; fi \
        || have docker || die "Docker install failed; try again, or install it as https://docs.docker.com/engine/install/ says, then re-run"
}

# ============================================================================
# Compose wrapper  — run against the prod stack, through sudo only if we must
# ============================================================================
# sudo drops the caller's variables, so the port has to be set behind it
compose() {
    $DOCKER_SUDO env ${DOCKER_SUDO:+-u HOME} NGINX_HOST_PORT="$HOST_PORT" docker compose "$@"
}

# The app is on this machine, so no proxy may answer for it. busybox wget knows
# neither --no-proxy nor no_proxy
http_probe() {
    if have curl; then curl --noproxy '*' -fsS "$1" >/dev/null 2>&1
    else env -u http_proxy wget -q -O /dev/null "$1" 2>/dev/null; fi
}

# The address compose.yml publishes on: busybox wget tries only ::1 for localhost
wait_healthy() {
    local url="http://127.0.0.1:${HOST_PORT}/api/challenges"
    for _ in $(seq 1 90); do
        if http_probe "$url"; then return 0; fi
        sleep 2
    done
    return 1
}

sudo_of_the_caller() {
    local caller="${SUDO_USER:-}" tool=sudo
    if [ -z "$caller" ]; then caller="${DOAS_USER:-}" tool=doas; fi
    if [ "$(id -u)" -eq 0 ] && [ -n "$caller" ] && [ "$caller" != "$(id -un 2>/dev/null)" ]; then
        printf '%s\n' "$tool"
    fi
}

needs_the_cache() { ! have docker || ! clone_at_hand >/dev/null; }

# ============================================================================
# Main
# ============================================================================
main() {
    local project folder caller_sudo as_root compose_cmd status refusal
    local -a folders
    banner
    if needs_the_cache; then
        use_a_cache_that_docker_can_open
        folders=("$CACHE_DIR")
        clone_at_hand >/dev/null || folders+=("$CACHE_DIR/$BINARY-src")
        refusal="$(RED="" RESET="" need_our_folders "${folders[@]}" 2>&1)" \
            || die "${refusal#  x }$(docker_folder_with_files_of_others)"
        make_tmp_dir
    fi
    ensure_docker

    header "Fetching rveng"
    project="$(resolve_project)"
    folder="$(printf '%q' "$project")"
    caller_sudo="$(sudo_of_the_caller)"
    as_root="${DOCKER_SUDO:-$caller_sudo}"
    compose_cmd="${as_root:+$as_root }docker compose -f ${folder}/compose.yml"
    cd "$project"
    ok "project at $project"
    if docker_is_from_snap && ! compose config -q 2>/dev/null; then
        die "Docker from snap cannot open $project. Move the clone to a folder in your home whose name does not start with a dot, then re-run"
    fi

    header "Building and starting (this compiles the frontend and engine image)"
    compose up -d --build || {
        status=$?
        blame_files_of_others
        blame_podman
        exit "$status"
    }

    header "Waiting for the app"
    if ! have curl && ! have wget; then
        warn "rveng was started but not checked, because that needs curl or wget"
    elif wait_healthy; then
        ok "rveng is answering on port ${HOST_PORT}"
        printf '\n%s\n' "  ${GREEN}${BOLD}rveng is running.${RESET}" >&2
    else
        blame_podman
        die "rveng does not answer on port ${HOST_PORT}. To see why:  ${compose_cmd} logs"
    fi

    cat >&2 <<FOOTER

  ${DIM}open:${RESET}          ${CYAN}http://localhost:${HOST_PORT}${RESET}

  ${DIM}stop:${RESET}          ${CYAN}${compose_cmd} down${RESET}
  ${DIM}logs:${RESET}          ${CYAN}${compose_cmd} logs -f${RESET}
FOOTER
    # An old just, such as the one of Ubuntu 24.04, cannot read the groups in there
    if [ -z "$caller_sudo" ] && just --summary >/dev/null 2>&1; then
        printf '%s\n' "  ${DIM}dev commands:${RESET}  ${CYAN}cd ${folder} && just${RESET}" >&2
    fi
    if [ -n "$DOCKER_SUDO" ] && ! docker_is_from_snap; then
        printf '\n%s\n' "  ${DIM}docker works without ${DOCKER_SUDO} once this user is in the docker group and has logged in again${RESET}" >&2
    fi
    printf '\n%s\n' "  ${DIM}docs: https://github.com/${REPO_OWNER}/${REPO_NAME}/tree/${DEFAULT_BRANCH}/${SUBDIR}${RESET}" >&2
}

main </dev/null
