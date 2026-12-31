#!/usr/bin/env bash
# ©AngelaMos | 2026
# install.sh

set -euo pipefail
# With CDPATH set, cd prints where it went, which would end up in a path below
unset CDPATH

REPO_OWNER="CarterPerez-dev"
REPO_NAME="khaos"
MODULE="github.com/CarterPerez-dev/khaos"
BINARY="khaos"
TAGLINE="Security chaos engineering"
REPO_URL="${KHAOS_REPO_URL:-https://github.com/${REPO_OWNER}/${REPO_NAME}.git}"
RELEASE_URL="${KHAOS_RELEASE_URL:-https://github.com/${REPO_OWNER}/${REPO_NAME}/releases}"
COMPOSE_URL="https://github.com/docker/compose/releases/download/v5.8.1"
DEFAULT_BRANCH="main"
# The oldest Go that fetches the version go.mod asks for by itself
GO_MIN="1.21"

START_PATH="$PATH"
SYSTEM_PATH="/usr/sbin:/usr/bin:/sbin:/bin"
[ -n "${HOME:-}" ] || { unset HOME; export HOME=~; }
CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}"
CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}"
INSTALL_DIR="${KHAOS_INSTALL_DIR:-$HOME/.local/bin}"
LINK_DIR=""
VERSION="${KHAOS_VERSION:-latest}"
SOURCE_DIR="${KHAOS_SOURCE_DIR:-}"
SOURCE_REF="${KHAOS_REF:-${KHAOS_REPO_URL:+$DEFAULT_BRANCH}}"
BUILD_SOURCE=0
SETUP_DOCKER=1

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

  _  ___   _    _    ___  ___
 | |/ / | | |  /_\  / _ \/ __|
 | ' <| |_| | / _ \| (_) \__ \
 |_|\_\\___/ /_/ \_\\___/|___/
ART
    printf '%s\n' "${RESET}" >&2
    printf '%s\n\n' "  ${DIM}${TAGLINE}${RESET}" >&2
}

SUDO=""
if [ "$(id -u)" -ne 0 ]; then
    if   have sudo; then SUDO="sudo"
    elif have doas; then SUDO="doas"; fi
fi

# sudo -v would ask for a password as soon as any rule in sudoers wants one, and
# openSUSE has such a rule for everybody
may_become_root() {
    [ "$(id -u)" -eq 0 ] || { [ -n "$SUDO" ] && $SUDO true; }
}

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

sha256_of() {
    if have sha256sum; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1
}

can_unpack() { have tar && have gzip; }

usage() {
    cat >&2 <<USAGE
install.sh: install ${BINARY}

  ./install.sh [options]
  curl -fsSL https://angelamos.com/${BINARY}/install.sh | bash

options:
  --prefix DIR    install dir (default: ${INSTALL_DIR})
  --version TAG   a particular release, such as v0.1.0
  --source        build from source instead of downloading a release
  --no-docker     install only ${BINARY} and leave Docker alone
  -h, --help      this help

It takes Linux on AMD64 or ARM64. Docker Engine and Compose are installed if
they are missing, which needs the rights of root. A Docker that is there stays
as it is.

environment:
  KHAOS_INSTALL_DIR, KHAOS_VERSION   the same as --prefix and --version
  KHAOS_RELEASE_URL                  where the releases are
  KHAOS_SOURCE_DIR                   the checkout that a build from source takes
  KHAOS_REF, KHAOS_REPO_URL          the branch or tag, and the repository, that
                                     it clones instead
USAGE
}
while [ $# -gt 0 ]; do
    case "$1" in
        --prefix) [ $# -ge 2 ] || die "--prefix needs a directory"
                  INSTALL_DIR="$2"; shift 2 ;;
        --prefix=*) INSTALL_DIR="${1#*=}"; shift ;;
        --version) [ $# -ge 2 ] || die "--version needs a release, such as v0.1.0"
                   VERSION="$2"; shift 2 ;;
        --version=*) VERSION="${1#*=}"; shift ;;
        --source) BUILD_SOURCE=1; shift ;;
        --no-docker) SETUP_DOCKER=0; shift ;;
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
case "$INSTALL_DIR" in
    *:*|*$'\n'*) die "a directory with a colon or a new line in its name cannot be on the PATH" ;;
esac
[[ "$VERSION" =~ ^(latest|v[0-9]+\.[0-9]+\.[0-9]+([-+][A-Za-z0-9.-]+)?)$ ]] \
    || die "--version needs a release, such as v0.1.0"
if [ "$VERSION" != latest ]; then SOURCE_REF="$VERSION"; fi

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
leave_the_home_that_sudo_kept GOPATH GOMODCACHE GOCACHE DOCKER_CONFIG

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

OS="$(uname -s)"; ARCH="$(uname -m)"
case "$OS" in
    Linux) OS="linux" ;;
    Darwin) die "macOS is not supported: ${BINARY} needs the network of Docker Engine on Linux. Run this in a Linux VM" ;;
    MINGW*|MSYS*|CYGWIN*) die "Windows unsupported. Use WSL." ;;
    *) die "unsupported OS: $OS" ;;
esac
case "$ARCH" in
    x86_64|amd64) ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *) die "unsupported arch: $ARCH" ;;
esac

is_project() { grep -qsx "module ${MODULE}"$'\r*' "$1/go.mod"; }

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
    if is_project "$cache"; then
        info "updating cached clone at $cache"
        git -C "$cache" pull --ff-only --quiet 2>/dev/null || warn "pull failed; using existing clone"
    else
        # It gets its name when it is complete, because git takes the rest of
        # one that was interrupted for an up to date clone without files
        info "cloning ${REPO_URL}"
        rm -rf "$cache.part"
        git clone -c core.autocrlf=false --depth 1 --branch "$DEFAULT_BRANCH" --quiet "$REPO_URL" "$cache.part" \
            || die "clone failed from ${REPO_URL}"
        is_project "$cache.part" || die "${REPO_URL} has no module ${MODULE}"
        if [ -e "$cache" ]; then
            kept="$cache.$(date +%Y%m%d-%H%M%S)"
            mv "$cache" "$kept" || die "cannot rename $cache"
            warn "$cache is incomplete or was changed. It is kept as $kept, and a new clone takes its place"
        fi
        mv "$cache.part" "$cache"
    fi
    printf '%s\n' "$cache"
}

clone_what_was_asked_for() {
    trap 'exit 130' INT
    have git || { warn "git missing, installing it"; pkg_install git ca-certificates; }
    have git || die "could not install git; install it then re-run"
    info "cloning ${SOURCE_REF} of ${REPO_URL} for this build only"
    git clone -c core.autocrlf=false --depth 1 --branch "$SOURCE_REF" --quiet "$REPO_URL" "$TMP_DIR/source" \
        || die "clone of ${SOURCE_REF} failed from ${REPO_URL}"
    is_project "$TMP_DIR/source" || die "${REPO_URL} has no module ${MODULE} in ${SOURCE_REF}"
    printf '%s\n' "$TMP_DIR/source"
}

find_project() {
    if [ -n "$SOURCE_DIR" ]; then
        is_project "$SOURCE_DIR" || die "KHAOS_SOURCE_DIR has no module ${MODULE}: ${SOURCE_DIR}"
        (cd "$SOURCE_DIR" && pwd)
    elif [ -n "$SOURCE_REF" ]; then
        clone_what_was_asked_for
    else
        resolve_project
    fi
}

fetch_go() {
    local latest archive wanted
    have curl || have wget || pkg_install curl ca-certificates || true
    can_unpack || pkg_install tar gzip || true
    can_unpack || die "could not install tar and gzip; install them then re-run"
    download "https://go.dev/VERSION?m=text" "$TMP_DIR/version" \
        || die "cannot reach go.dev to download Go"
    latest="$(head -n1 "$TMP_DIR/version")"
    archive="${latest}.${OS}-${ARCH}.tar.gz"

    info "downloading ${latest} for this build only"
    download "https://dl.google.com/go/${archive}" "$TMP_DIR/go.tgz" \
        || die "failed to download ${archive}"
    download "https://dl.google.com/go/${archive}.sha256" "$TMP_DIR/go.sha256" \
        || die "failed to download the checksum of ${archive}"
    wanted="$(cut -d' ' -f1 "$TMP_DIR/go.sha256")"
    [ "$(sha256_of "$TMP_DIR/go.tgz")" = "$wanted" ] \
        || die "${archive} does not match its checksum"

    tar -C "$TMP_DIR" -xzf "$TMP_DIR/go.tgz" || die "failed to extract Go"
    go() { XDG_CONFIG_HOME="$TMP_DIR/config" "$TMP_DIR/go/bin/go" "$@"; }
    export GOPATH="$TMP_DIR/gopath" GOMODCACHE="$TMP_DIR/gomodcache" GOCACHE="$TMP_DIR/gocache"
    export GOFLAGS="-modcacherw"
    ok "$(go env GOVERSION), checksum verified"
}

need_toolchain() {
    unset GOROOT GOEXPERIMENT GOTMPDIR GOAMD64 GOARM64
    export GOTOOLCHAIN=auto GO111MODULE=on GOWORK=off
    local current=""
    if have go; then
        current="$(cd / && go env GOVERSION 2>/dev/null | sed 's/^go//')" || current=""
    fi
    if [ -n "$current" ] \
        && [ "$(printf '%s\n%s\n' "$GO_MIN" "$current" | sort -V | head -n1)" = "$GO_MIN" ]; then
        ok "go $current"
        return
    fi
    if [ -n "$current" ]; then
        warn "go $current is older than ${GO_MIN} and cannot build this"
    fi
    fetch_go
}

build_from_source() {
    local vcs=auto
    # The version comes from git, which does not answer root about a clone
    # that belongs to somebody else
    git rev-parse HEAD >/dev/null 2>&1 || vcs=false
    info "building ${BINARY}"
    CGO_ENABLED=0 GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" \
        go build -buildvcs="$vcs" -mod=readonly -trimpath -ldflags="-s -w" \
        -o "$TMP_DIR/$BINARY" "./cmd/${BINARY}" && return
    [ ! -d "$TMP_DIR/go" ] || die "the build failed"
    warn "the build with your Go failed; trying again with one for this build only"
    fetch_go
    build_from_source
}

try_prebuilt() {
    local archive="${BINARY}_${OS}_${ARCH}.tar.gz" from="$RELEASE_URL/latest/download" wanted
    [ "$VERSION" = latest ] || from="$RELEASE_URL/download/$VERSION"
    have curl || have wget || (trap 'exit 130' INT; pkg_install curl ca-certificates) || true
    have curl || have wget || { warn "no curl or wget to download a release; will build from source"; return 1; }
    info "looking for a release for ${OS}/${ARCH}"
    download "$from/$archive" "$TMP_DIR/$archive" \
        || { warn "there is no release to download; will build from source"; return 1; }
    download "$from/checksums.txt" "$TMP_DIR/checksums.txt" \
        || die "the release has no checksums.txt, so nothing of it is installed"
    wanted="$(sed -nE "s/^([0-9a-f]{64}) [ *]${archive}\$/\1/p" "$TMP_DIR/checksums.txt")"
    [ "$(sha256_of "$TMP_DIR/$archive")" = "$wanted" ] \
        || die "${archive} does not match its checksum"
    can_unpack || (trap 'exit 130' INT; pkg_install tar gzip) || true
    can_unpack || { warn "no tar or gzip to unpack the release; will build from source"; return 1; }
    tar -C "$TMP_DIR" -xzf "$TMP_DIR/$archive" "$BINARY" || die "failed to extract ${archive}"
}

install_compose() {
    if docker compose version >/dev/null 2>&1; then return; fi
    local plugins="${DOCKER_CONFIG:-$HOME/.docker}/cli-plugins" plugin=docker-compose-linux-x86_64 wanted
    [ "$ARCH" = amd64 ] || plugin=docker-compose-linux-aarch64
    info "installing Docker Compose"
    download "$COMPOSE_URL/$plugin" "$TMP_DIR/docker-compose" || die "failed to download $plugin"
    download "$COMPOSE_URL/$plugin.sha256" "$TMP_DIR/compose.sha256" \
        || die "failed to download the checksum of $plugin"
    wanted="$(cut -d' ' -f1 "$TMP_DIR/compose.sha256")"
    [ "$(sha256_of "$TMP_DIR/docker-compose")" = "$wanted" ] || die "$plugin does not match its checksum"
    need_our_folders "$plugins"
    mkdir -p "$plugins"
    install -m 0755 "$TMP_DIR/docker-compose" "$plugins/docker-compose"
    docker compose version >/dev/null 2>&1 || die "Docker Compose does not start"
}

need_root() {
    may_become_root || die "$1 takes the rights of root; do that first and re-run, or leave Docker out with --no-docker"
}

docker_of_the_distribution() {
    if   have apt-get; then pkg_install docker.io docker-cli || pkg_install docker.io
    elif have dnf;     then pkg_install moby-engine || pkg_install docker
    elif have apk;     then pkg_install docker docker-cli-compose
    else                    pkg_install docker docker-buildx docker-compose; fi
}

install_docker() {
    case "$(docker --version 2>/dev/null || true)" in
        podman*) die "docker is podman on this machine, and ${BINARY} needs Docker Engine. Remove the package podman-docker, then re-run to get it, or leave it out with --no-docker" ;;
    esac
    if have docker; then return; fi
    need_root "installing Docker"
    info "installing Docker Engine"
    if have apt-get || have dnf; then
        download https://get.docker.com "$TMP_DIR/docker-install.sh" || die "cannot reach get.docker.com to install Docker"
        $SUDO sh "$TMP_DIR/docker-install.sh" >&2 || true
    fi
    # The script of Docker refuses distributions that it does not know, such as Kali
    have docker || docker_of_the_distribution || true
    have docker || die "could not install Docker; install it then re-run, or leave it out with --no-docker"
}

start_docker() {
    if $SUDO docker info >/dev/null 2>&1; then return; fi
    info "starting the Docker daemon"
    if have systemctl; then
        $SUDO systemctl enable --now docker >&2 || true
    elif have rc-service; then
        $SUDO rc-update add docker default >&2 || true
        $SUDO rc-service docker start >&2 || true
    else
        die "nothing here can start Docker as a service; start it then re-run, or leave it out with --no-docker"
    fi
    for _ in {1..30}; do
        if $SUDO docker info >/dev/null 2>&1; then return; fi
        sleep 1
    done
    die "Docker did not start within 30 seconds; start it then re-run, or leave it out with --no-docker"
}

need_docker_access() {
    local endpoint user
    if docker info >/dev/null 2>&1; then return; fi
    endpoint="$(docker context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null || true)"
    if [ -n "${DOCKER_HOST:-}${DOCKER_CONTEXT:-}" ] \
        || { [ -n "$endpoint" ] && [ "$endpoint" != unix:///var/run/docker.sock ]; }; then
        die "the Docker that your settings name does not answer, and they stay as they are: ${DOCKER_HOST:-$endpoint}"
    fi
    need_root "starting Docker and giving you access to it"
    start_docker
    if [ "$(id -u)" -ne 0 ]; then
        user="$(id -un)"
        warn "$user may use Docker from now on, which is as good as being root"
        $SUDO env PATH="$SYSTEM_PATH" usermod -aG docker "$user" 2>/dev/null \
            || $SUDO env PATH="$SYSTEM_PATH" addgroup "$user" docker >&2 || true
        have setfacl || pkg_install acl || true
        $SUDO setfacl -m "u:$user:rw" /var/run/docker.sock || true
    fi
    docker info >/dev/null 2>&1 || die "this user still cannot reach Docker; log in again and re-run"
}

is_for_everybody() {
    [ "$(id -u)" -eq 0 ] || return 1
    case "$INSTALL_DIR/" in "$HOME"/*) return 1 ;; esac
}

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

is_on_path() {
    case ":$START_PATH:" in *":$1:"*) ;; *) return 1 ;; esac
}

may_link_in() {
    [ -d "$1" ] && [ -w "$1" ] && { [ "$(id -u)" -ne 0 ] || is_ours "$1"; }
}

has_room_for_a_link() {
    [ ! -e "$1/$BINARY" ] || [ -L "$1/$BINARY" ]
}

choose_link_dir() {
    local folder found
    local -a folders
    if is_on_path "$INSTALL_DIR"; then LINK_DIR="$INSTALL_DIR"; return; fi
    if is_for_everybody && others_can_change "$INSTALL_DIR"; then return; fi
    # Behind another khaos on the PATH, such as one for everybody, nobody would find a link
    found="$(PATH="$START_PATH" command -v "$BINARY" || true)"
    if [ -f "$found" ] && [ ! -L "$found" ] && ! [ "$found" -ef "$INSTALL_DIR/$BINARY" ]; then return; fi
    IFS=: read -r -a folders <<< "$START_PATH"
    for folder in "${folders[@]}"; do
        case "$folder" in
            /*) if may_link_in "$folder" && has_room_for_a_link "$folder"; then LINK_DIR="$folder"; return; fi ;;
        esac
    done
    for folder in /usr/local/bin /usr/bin; do
        if is_on_path "$folder" && has_room_for_a_link "$folder" && may_become_root; then LINK_DIR="$folder"; return; fi
    done
}

link_in() {
    if [ -w "$1" ]; then ln -sfn "$INSTALL_DIR/$BINARY" "$1/$BINARY"
    else $SUDO ln -sfn "$INSTALL_DIR/$BINARY" "$1/$BINARY"; fi
}

put_in_place() {
    if is_for_everybody; then umask 022; fi
    if mkdir -p "$INSTALL_DIR" 2>/dev/null && [ -w "$INSTALL_DIR" ]; then
        NEW_BINARY="$INSTALL_DIR/$BINARY.part"
        install -m 0755 "$TMP_DIR/$BINARY" "$NEW_BINARY" && mv -f "$NEW_BINARY" "$INSTALL_DIR/$BINARY"
    else
        may_become_root || return 1
        umask 022
        $SUDO mkdir -p "$INSTALL_DIR" \
            && $SUDO install -m 0755 "$TMP_DIR/$BINARY" "$INSTALL_DIR/$BINARY.part" \
            && $SUDO mv -f "$INSTALL_DIR/$BINARY.part" "$INSTALL_DIR/$BINARY"
    fi
}

install_binary() {
    local found
    put_in_place || die "cannot write to $INSTALL_DIR; choose another directory with --prefix"
    ok "installed ${INSTALL_DIR}/${BINARY} ($(du -h "$INSTALL_DIR/$BINARY" | cut -f1))"
    choose_link_dir
    if ! [ "$LINK_DIR" -ef "$INSTALL_DIR" ]; then
        if [ -n "$LINK_DIR" ]; then link_in "$LINK_DIR"; fi
        wire_path
    fi
    if [ -z "$LINK_DIR" ]; then return; fi
    found="$(PATH="$START_PATH" command -v "$BINARY" || true)"
    # An earlier run with another --prefix made this link
    if [ -L "$found" ] && ! [ "$found" -ef "$INSTALL_DIR/$BINARY" ]; then link_in "$(dirname "$found")"; fi
}

tell_who_can_run_it() {
    local user caller="${SUDO_USER:-}" tool=sudo
    user="$(id -un 2>/dev/null || true)"
    if [ -z "$caller" ]; then caller="${DOAS_USER:-}" tool=doas; fi
    # su leaves the name of whoever becomes root in USER
    if [ -z "$caller" ] && [ "$(id -u)" -eq 0 ] && id "${USER:-}" >/dev/null 2>&1; then caller="${USER:-}" tool=su; fi
    if [ "${caller:-$user}" = "$user" ] || [ ! -O "$HOME" ]; then return; fi
    case "$INSTALL_DIR" in
        "$HOME"/*) warn "$BINARY is installed for $user only; to use it as $caller, run the installer again without $tool" ;;
    esac
}

main() {
    banner
    if [ -d "$INSTALL_DIR/$BINARY" ]; then
        die "$INSTALL_DIR/$BINARY is a folder; choose another directory with --prefix"
    fi
    if [ -e "$INSTALL_DIR/$BINARY" ]; then
        info "existing install at $INSTALL_DIR/$BINARY, updating"
    fi

    local project=""
    local -a folders=("$INSTALL_DIR" "$CACHE_DIR" "$CACHE_DIR/$BINARY")
    [ -n "$SOURCE_DIR$SOURCE_REF" ] || clone_at_hand >/dev/null || folders+=("$CACHE_DIR/$BINARY-src")
    need_our_folders "${folders[@]}"
    make_tmp_dir
    if [ "$BUILD_SOURCE" -eq 1 ] || ! try_prebuilt; then
        project="$(find_project)"
        cd "$project"
        need_toolchain
        build_from_source
    fi
    "$TMP_DIR/$BINARY" version >&2 || die "the new ${BINARY} does not start, so it was not installed"
    if [ "$SETUP_DOCKER" -eq 1 ]; then
        install_docker
        install_compose
        need_docker_access
        ok "Docker Engine and Compose are ready"
    fi
    install_binary

    printf '\n%s\n\n' "  ${GREEN}${BOLD}${BINARY} is ready.${RESET}" >&2
    if [ -n "$LINK_DIR" ]; then tell_who_can_run_it; fi
    path_hint
    if [ "$SETUP_DOCKER" -eq 0 ]; then
        warn "the experiments need Docker Engine and Compose, which this run left alone"
    fi
    cat >&2 <<FOOTER
  ${DIM}quick start:${RESET}
    ${CYAN}${BINARY} range up${RESET}         start the practice targets in Docker
    ${CYAN}${BINARY} catalog${RESET}          list the experiments
    ${CYAN}${BINARY}${RESET}                  open the console

  ${DIM}every option:${RESET}    ${CYAN}${BINARY} --help${RESET}
FOOTER
    # The recipes call go, and a copy that this installer brought is deleted.
    # The just of Ubuntu 24.04 is too old to read them.
    if [ -n "$project" ] && caller_can_open "$project" && [ ! -d "$TMP_DIR/go" ] && [ ! -d "$TMP_DIR/source" ] \
        && just --list >/dev/null 2>&1; then
        printf '%s\n' "  ${DIM}dev commands:${RESET}    cd $(printf '%q' "$project") && just" >&2
    fi
    printf '\n%s\n' "  ${DIM}docs: https://github.com/${REPO_OWNER}/${REPO_NAME}${RESET}" >&2
}

main </dev/null
