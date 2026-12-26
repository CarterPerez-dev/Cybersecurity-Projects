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

# ============================================================================
# CONFIG
# ============================================================================
REPO_OWNER="CarterPerez-dev"
REPO_NAME="Cybersecurity-Projects"
PROJECT_SUBDIR="PROJECTS/advanced/rveng"
TAGLINE="interactive reverse-engineering learning platform"
REPO_URL="https://github.com/${REPO_OWNER}/${REPO_NAME}.git"
DEFAULT_BRANCH="main"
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
trap '[ $? -eq 0 ] || printf "%s\n" "${RED}x install failed${RESET}" >&2' EXIT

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
    if have sudo; then SUDO="sudo"; fi
fi

pkg_install() {
    if   have apt-get; then $SUDO apt-get update -y || warn "apt update had errors; continuing"
                            $SUDO apt-get install -y --no-install-recommends "$@"
    elif have dnf;     then $SUDO dnf install -y "$@"
    elif have pacman;  then $SUDO pacman -S --needed --noconfirm "$@"
    elif have zypper;  then $SUDO zypper install -y "$@"
    elif have apk;     then $SUDO apk add "$@"
    elif have brew;    then brew install "$@"
    else die "no known package manager; install manually: $*"; fi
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
is_rveng() {
    grep -qx 'name: rveng' "$1/compose.yml" 2>/dev/null
}

# Prints the project folder, so everything it calls has to stay off stdout
resolve_project() {
    local dir
    for dir in "$PWD" "$(dirname "${BASH_SOURCE[0]:-.}")"; do
        if is_rveng "$dir"; then (cd "$dir" && pwd); return; fi
    done
    have git || { warn "git missing; installing it"; pkg_install git >&2; }
    have git || die "could not install git; install it then re-run"
    local cache="${XDG_CACHE_HOME:-$HOME/.cache}/rveng-src"
    if [ -d "$cache/.git" ]; then
        info "updating cached clone at $cache"
        git -C "$cache" pull --ff-only --quiet 2>/dev/null || warn "pull failed; using existing clone"
    else
        info "cloning ${REPO_URL}"
        git clone --depth 1 --branch "$DEFAULT_BRANCH" --quiet "$REPO_URL" "$cache" \
            || die "clone failed from ${REPO_URL}"
    fi
    printf '%s\n' "$cache/$PROJECT_SUBDIR"
}

# ============================================================================
# Docker  — the only real dependency; install it if missing
# ============================================================================
DOCKER_SUDO=""

docker_state() {
    local answer
    if answer="$(docker info 2>&1)"; then echo ready; return; fi
    case "$answer" in
        *"permission denied"*) echo denied ;;
        *) echo stopped ;;
    esac
}

# Only systemd reports back once the daemon answers
start_docker() {
    info "starting the Docker daemon"
    if   have systemctl;  then $SUDO systemctl start docker 2>/dev/null || return 0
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
        warn "this user may not use the Docker socket; running docker through sudo"
        if $SUDO docker info >/dev/null 2>&1; then DOCKER_SUDO="$SUDO"; state=ready; fi
    fi
    case "$state" in
        denied) die "this user may not use the Docker socket; join the docker group, log in again and re-run" ;;
        stopped) die "Docker is installed but the daemon is not running; start it and re-run" ;;
    esac
    if ! compose version >/dev/null 2>&1; then
        info "installing the Docker Compose plugin"
        install_compose || die "install the Docker Compose v2 plugin, then re-run"
    fi
    ok "docker $(docker --version | awk '{print $3}' | tr -d ,)"
}

# The name of the plugin depends on who packages it: Docker, Ubuntu, Alpine, or
# one of the others. On Ubuntu, docker-compose is version 1, so it comes last
install_compose() {
    local name names="docker-compose"
    if   have apt-get; then names="docker-compose-plugin docker-compose-v2 docker-compose"
    elif have dnf;     then names="docker-compose-plugin docker-compose"
    elif have apk;     then names="docker-cli-compose"; fi
    for name in $names; do
        if (pkg_install "$name") >/dev/null 2>&1 && compose version >/dev/null 2>&1; then return 0; fi
    done
    return 1
}

# Docker's own script only knows the relatives of Debian and Fedora. The other
# distributions package Docker themselves
install_docker() {
    if ! have apt-get && ! have dnf && { have pacman || have zypper; }; then
        info "installing Docker from the packages of this distribution"
        pkg_install docker docker-buildx docker-compose >&2 || die "Docker install failed"
    elif have apk; then
        info "installing Docker from the packages of this distribution"
        pkg_install docker docker-cli-compose >&2 || die "Docker install failed"
    else
        info "installing Docker via get.docker.com"
        run_docker_script
    fi
    if   have systemctl; then $SUDO systemctl enable docker >/dev/null 2>&1 || true
    elif have rc-update; then $SUDO rc-update add docker default >/dev/null 2>&1 || true; fi
    if [ -n "$SUDO" ]; then
        if   have usermod;  then $SUDO usermod -aG docker "$(id -un)" 2>/dev/null || true
        elif have addgroup; then $SUDO addgroup "$(id -un)" docker 2>/dev/null || true; fi
    fi
}

run_docker_script() {
    local tmp
    tmp="$(mktemp)"
    if   have curl; then curl -fsSL https://get.docker.com -o "$tmp"
    elif have wget; then wget -qO "$tmp" https://get.docker.com
    else die "need curl or wget to install Docker"; fi
    $SUDO sh "$tmp" || { rm -f "$tmp"; die "Docker install failed"; }
    rm -f "$tmp"
}

# ============================================================================
# Compose wrapper  — run against the prod stack, through sudo only if we must
# ============================================================================
# sudo drops the caller's variables, so the port has to be set behind it
compose() {
    $DOCKER_SUDO env NGINX_HOST_PORT="$HOST_PORT" docker compose "$@"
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

# ============================================================================
# Main
# ============================================================================
main() {
    local docker_cmd
    banner
    ensure_docker
    docker_cmd="${DOCKER_SUDO:+$DOCKER_SUDO }docker"

    header "Fetching rveng"
    PROJECT="$(resolve_project)"
    [ -d "$PROJECT" ] || die "could not locate the rveng project directory"
    cd "$PROJECT"
    ok "project at $PROJECT"

    header "Building and starting (this compiles the frontend and engine image)"
    compose up -d --build

    header "Waiting for the app"
    if ! have curl && ! have wget; then
        warn "rveng was started but not checked, because that needs curl or wget"
    elif wait_healthy; then
        ok "rveng is answering on port ${HOST_PORT}"
        printf '\n%s\n' "  ${GREEN}${BOLD}rveng is running.${RESET}" >&2
    else
        die "rveng does not answer on port ${HOST_PORT}; run '${docker_cmd} compose logs' in $PROJECT to see why"
    fi

    cat >&2 <<FOOTER

  ${DIM}open:${RESET}   ${CYAN}http://localhost:${HOST_PORT}${RESET}

  ${DIM}stop:${RESET}   ${CYAN}${docker_cmd} compose down${RESET}   ${DIM}(in $PROJECT)${RESET}
  ${DIM}logs:${RESET}   ${CYAN}${docker_cmd} compose logs -f${RESET}
FOOTER
    if [ -n "$DOCKER_SUDO" ]; then
        printf '%s\n' "  ${DIM}docker works without sudo once this user is in the docker group and has logged in again${RESET}" >&2
    fi
    if have just; then
        cat >&2 <<'JUST'
  just lifecycle: just up / just down / just logs / just dev-up (hot-reload)
JUST
    fi
    printf '%s\n' "  ${DIM}docs: https://github.com/${REPO_OWNER}/${REPO_NAME}/tree/main/${PROJECT_SUBDIR}${RESET}" >&2
    return 0
}

main "$@" </dev/null
