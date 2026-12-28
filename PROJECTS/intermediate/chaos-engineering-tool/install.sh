#!/usr/bin/env bash
# ©AngelaMos | 2026
# install.sh

set -euo pipefail
# With CDPATH set, cd prints where it went, which would end up in a path below
unset CDPATH

BINARY=khaos
REPO_URL="${KHAOS_REPO_URL:-https://github.com/CarterPerez-dev/khaos.git}"
RELEASE_URL="${KHAOS_RELEASE_URL:-https://github.com/CarterPerez-dev/khaos/releases}"
INSTALL_DIR="${KHAOS_INSTALL_DIR:-${HOME:?HOME must be set}/.local/bin}"
CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}"
CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}"
VERSION="${KHAOS_VERSION:-latest}"
SOURCE_REF="${KHAOS_REF:-main}"
SOURCE_DIR="${KHAOS_SOURCE_DIR:-}"
GO_VERSION="${KHAOS_GO_VERSION:-}"
START_PATH="$PATH"
BUILD_SOURCE=0
SETUP_DOCKER=1
TMP_DIR=""
NEW_BINARY=""
LINK_DIR=""
OS=""
ARCH=""
GO_BIN=""
SUDO=""

if [ -t 2 ] && [ -z "${NO_COLOR:-}" ]; then
    BOLD=$'\033[1m'
    CYAN=$'\033[36m'
    GREEN=$'\033[32m'
    YELLOW=$'\033[33m'
    RED=$'\033[31m'
    RESET=$'\033[0m'
else
    BOLD="" CYAN="" GREEN="" YELLOW="" RED="" RESET=""
fi

info() { printf '%s\n' "  ${CYAN}+${RESET} $*" >&2; }
ok() { printf '%s\n' "  ${GREEN}+${RESET} $*" >&2; }
warn() { printf '%s\n' "  ${YELLOW}!${RESET} $*" >&2; }
die() { printf '%s\n' "  ${RED}x${RESET} $*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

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
    { mkdir -p "$CACHE_DIR" && TMP_DIR="$(mktemp -d "$CACHE_DIR/$BINARY-build.XXXXXX")"; } \
        || die "cannot write to $CACHE_DIR; give the folder back to your user or set XDG_CACHE_HOME"
    export TMPDIR="$TMP_DIR"
}

usage() {
    cat >&2 <<USAGE
khaos installer

  curl -fsSL https://angelamos.com/khaos/install.sh | bash
  bash install.sh [options]

Options:
  --prefix DIR     Binary directory, as an absolute path (default: ~/.local/bin)
  --version TAG    Install a particular release, such as v0.1.0
  --source         Build from source instead of downloading a binary
  --no-docker      Install only Khaos; leave Docker setup to the operator
  -h, --help       Show this help

Supports Linux AMD64 and ARM64 with native Docker Engine networking.
Installs Docker and Compose when absent. Administrative setup may use sudo.
Existing Docker endpoints and running services are preserved.

Environment: KHAOS_INSTALL_DIR, KHAOS_VERSION, KHAOS_SOURCE_DIR,
KHAOS_REF, KHAOS_REPO_URL, KHAOS_RELEASE_URL, KHAOS_GO_VERSION,
XDG_CACHE_HOME, NO_COLOR.
USAGE
}

parse_args() {
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --prefix|--version)
                if [ "$#" -lt 2 ] || [ -z "$2" ]; then die "$1 needs a value"; fi
                case "$2" in --*) die "$1 needs a value" ;; esac
                if [ "$1" = --prefix ]; then INSTALL_DIR="$2"; else VERSION="$2"; fi
                shift 2
                ;;
            --prefix=*) INSTALL_DIR="${1#*=}"; shift ;;
            --version=*) VERSION="${1#*=}"; shift ;;
            --source) BUILD_SOURCE=1; shift ;;
            --no-docker) SETUP_DOCKER=0; shift ;;
            -h|--help) usage; exit 0 ;;
            *) die "Unknown option: $1 (try --help)" ;;
        esac
    done
    case "$INSTALL_DIR" in
        /*) ;;
        *) die "--prefix must be an absolute directory" ;;
    esac
    [ "$INSTALL_DIR" = / ] || INSTALL_DIR="${INSTALL_DIR%/}"
    case "$CACHE_DIR" in /*) ;; *) CACHE_DIR="$PWD/$CACHE_DIR"; export XDG_CACHE_HOME="$CACHE_DIR" ;; esac
    case "$INSTALL_DIR" in
        *:*|*$'\n'*|*$'\r'*) die "The install directory cannot contain colons or newlines" ;;
    esac
    [[ "$VERSION" == latest || "$VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([-+][A-Za-z0-9.-]+)?$ ]] ||
        die "--version must be latest or a release tag such as v0.1.0"
}

is_ours() {
    local folder="$1"
    until [ -e "$folder" ]; do folder="$(dirname "$folder")"; done
    [ -O "$folder" ]
}

leave_the_home_that_sudo_kept() {
    local caller="${SUDO_USER:-}" tool=sudo refusal folder
    if [ -z "$caller" ]; then caller="${DOAS_USER:-}" tool=doas; fi
    if [ -n "$caller" ]; then
        refusal="run this as $caller, without $tool; it asks for the rights of root where it needs them"
        if [ "$(id -u)" -eq 0 ] && ! is_ours "$INSTALL_DIR"; then die "$refusal"; fi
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

banner() {
    printf '\n%s%s' "$BOLD" "$CYAN" >&2
    cat >&2 <<'ART'
  _  ___   _    _    ___  ___
 | |/ / | | |  /_\  / _ \/ __|
 | ' <| |_| | / _ \| (_) \__ \
 |_|\_\\___/ /_/ \_\\___/|___/
ART
    printf '%s\n  Security chaos engineering\n\n' "$RESET" >&2
}

platform() {
    case "$(uname -s)" in
        Linux) OS=linux ;;
        Darwin) die "Khaos requires Linux Docker networking. Run this installer inside a Linux VM." ;;
        MINGW*|MSYS*|CYGWIN*) die "Run this installer inside a Linux VM or WSL2 with a native Docker Engine." ;;
        *) die "Unsupported operating system: $(uname -s)" ;;
    esac
    case "$(uname -m)" in
        x86_64|amd64) ARCH=amd64 ;;
        aarch64|arm64) ARCH=arm64 ;;
        *) die "Unsupported architecture: $(uname -m). Supported: AMD64, ARM64." ;;
    esac
}

# sudo -v would ask for a password as soon as any rule in sudoers wants one, and
# openSUSE has such a rule for everybody
may_become_root() {
    [ "$(id -u)" -eq 0 ] || { have sudo && sudo true; } || { have doas && doas true; }
}

root_access() {
    if [ "$(id -u)" -eq 0 ]; then
        SUDO=""
    elif have sudo; then
        SUDO=sudo
        sudo true || die "Administrative access is required for this installation step"
    elif have doas; then
        SUDO=doas
    else
        die "This step needs root, sudo, or doas. A writable PATH directory and --no-docker avoid system setup."
    fi
}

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

pkg_install() {
    root_access
    if have apt-get; then
        $SUDO apt-get update -q ||
            warn "Some package lists could not be updated; continuing with the ones that are there"
        $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$@"
    elif have dnf; then
        $SUDO dnf install -y "$@"
    elif have pacman; then
        pacman_install "$@"
    elif have zypper; then
        $SUDO zypper --non-interactive install "$@"
    elif have apk; then
        $SUDO apk add --no-cache "$@"
    elif have brew; then
        brew install "$@"
    else
        die "No supported package manager found; required packages: $*"
    fi
} >&2

download() {
    if have curl; then
        curl --fail --silent --show-error --location --retry 3 \
            --connect-timeout 15 --max-time 300 "$1" --output "$2"
    elif have wget; then
        wget --no-verbose --timeout=30 --tries=3 --output-document="$2" "$1"
    else
        die "curl or wget is required to download installation files"
    fi
}

digest() {
    if have sha256sum; then
        sha256sum "$1" | awk '{print $1}'
    elif have shasum; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        die "No SHA-256 verifier found; install coreutils or perl-Digest-SHA"
    fi
}

verify_checksum() {
    local expected="$1" actual
    [[ "$expected" =~ ^[a-fA-F0-9]{64}$ ]] || die "Missing or invalid SHA-256 checksum for $2"
    actual="$(digest "$2")"
    [ "${actual,,}" = "${expected,,}" ] || die "Checksum mismatch for $2; refusing this download"
}

prebuilt() {
    local base asset expected
    asset="${BINARY}_${OS}_${ARCH}.tar.gz"
    if [ "$VERSION" = latest ]; then
        base="$RELEASE_URL/latest/download"
    else
        base="$RELEASE_URL/download/$VERSION"
    fi
    info "Looking for a verified $OS/$ARCH release"
    if ! download "$base/$asset" "$TMP_DIR/$asset"; then
        warn "Release download unavailable; building from source"
        return 1
    fi
    download "$base/checksums.txt" "$TMP_DIR/checksums.txt" ||
        die "The release is missing checksums.txt; refusing an unchecked binary"
    expected="$(awk -v file="$asset" '$2 == file || $2 == "*" file {print $1}' "$TMP_DIR/checksums.txt")"
    verify_checksum "$expected" "$TMP_DIR/$asset"
    tar -xzf "$TMP_DIR/$asset" -C "$TMP_DIR" --no-same-owner "$BINARY" ||
        die "Could not extract the release executable"
    if [ ! -f "$TMP_DIR/$BINARY" ] || [ -L "$TMP_DIR/$BINARY" ]; then
        die "The release does not contain a regular $BINARY executable"
    fi
    chmod 0755 "$TMP_DIR/$BINARY"
    "$TMP_DIR/$BINARY" version >&2 || die "The release executable failed its version check"
    return 0
}

is_checkout() {
    [ -f "$1/cmd/khaos/main.go" ] &&
        grep -qsx 'module github.com/CarterPerez-dev/khaos'$'\r*' "$1/go.mod"
}

resolve_source() {
    local self cache origin kept
    if [ -n "$SOURCE_DIR" ]; then
        is_checkout "$SOURCE_DIR" || die "KHAOS_SOURCE_DIR is not a Khaos checkout: $SOURCE_DIR"
        SOURCE_DIR="$(cd "$SOURCE_DIR" && pwd -P)"
        return
    fi
    if [ "$VERSION" = latest ] && is_checkout "$PWD"; then
        SOURCE_DIR="$PWD"
        return
    fi
    self="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
    if [ "$VERSION" = latest ] && is_checkout "$self"; then
        SOURCE_DIR="$self"
        return
    fi
    if ! have git; then pkg_install git ca-certificates; fi
    have git || die "Git installation did not provide git"
    if [ "$VERSION" != latest ]; then SOURCE_REF="$VERSION"; fi
    [[ "$SOURCE_REF" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || die "Invalid KHAOS_REF: $SOURCE_REF"
    cache="$CACHE_DIR/khaos/install/source/$SOURCE_REF"
    if is_checkout "$cache"; then
        origin="$(git -C "$cache" remote get-url origin)"
        [ "$origin" = "$REPO_URL" ] || die "The source cache has a different origin: $cache"
        [ -z "$(git -C "$cache" status --porcelain)" ] || die "The source cache contains edits: $cache"
        if [ "$VERSION" = latest ]; then
            [ "$(git -C "$cache" branch --show-current)" = "$SOURCE_REF" ] ||
                die "The source cache is on an unexpected branch: $cache"
            git -C "$cache" pull --ff-only >&2
        fi
    else
        # It gets its name when it is complete, because git takes the rest of
        # one that was interrupted for an up to date clone without files
        mkdir -p "$(dirname "$cache")"
        rm -rf "$cache.part"
        git clone -c core.autocrlf=false --depth 1 --branch "$SOURCE_REF" "$REPO_URL" "$cache.part" >&2
        is_checkout "$cache.part" || die "$REPO_URL has no Khaos in $SOURCE_REF"
        if [ -e "$cache" ]; then
            kept="$cache.$(date +%Y%m%d-%H%M%S)"
            mv "$cache" "$kept" || die "cannot rename $cache"
            warn "$cache is incomplete or was changed. It is kept as $kept, and a new clone takes its place"
        fi
        mv "$cache.part" "$cache"
    fi
    SOURCE_DIR="$cache"
}

version_at_least() {
    [ "$(printf '%s\n' "$1" "$2" | sort -V | head -n 1)" = "$2" ]
}

toolchain() {
    local current archive expected destination
    if have go; then
        current="$(GOTOOLCHAIN=local go env GOVERSION)"
        if version_at_least "${current#go}" 1.26.0; then
            GO_BIN="$(command -v go)"
            return
        fi
    fi
    if [ -z "$GO_VERSION" ]; then
        download 'https://go.dev/VERSION?m=text' "$TMP_DIR/go-version"
        IFS= read -r GO_VERSION < "$TMP_DIR/go-version"
    fi
    GO_VERSION="${GO_VERSION#go}"
    [[ "$GO_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "Invalid Go version: $GO_VERSION"
    version_at_least "$GO_VERSION" 1.26.0 || die "Khaos requires Go 1.26 or newer"
    destination="$CACHE_DIR/khaos/install/toolchains/go$GO_VERSION-$OS-$ARCH"
    GO_BIN="$destination/go/bin/go"
    if [ -x "$GO_BIN" ]; then return; fi
    archive="go${GO_VERSION}.${OS}-${ARCH}.tar.gz"
    info "Installing Go $GO_VERSION into the private build cache"
    download 'https://go.dev/dl/?mode=json&include=all' "$TMP_DIR/go-releases.json"
    expected="$(awk -v archive="$archive" '
        /"filename":/ { wanted = index($0, "\"" archive "\"") > 0 }
        wanted && /"sha256":/ {gsub(/[",[:space:]]/, ""); sub(/^sha256:/, ""); print; exit}
    ' "$TMP_DIR/go-releases.json")"
    download "https://go.dev/dl/$archive" "$TMP_DIR/$archive"
    verify_checksum "$expected" "$TMP_DIR/$archive"
    mkdir -p "$TMP_DIR/toolchain" "$(dirname "$destination")"
    tar -xzf "$TMP_DIR/$archive" -C "$TMP_DIR/toolchain" --no-same-owner
    [ -x "$TMP_DIR/toolchain/go/bin/go" ] || die "Go download did not contain a working toolchain"
    rm -rf -- "$destination"
    mv "$TMP_DIR/toolchain" "$destination"
    "$GO_BIN" version >&2
}

build_source() {
    resolve_source
    toolchain
    info "Building a static Khaos binary"
    (
        cd "$SOURCE_DIR"
        unset GOROOT
        # The version comes from git, which does not answer root about a clone
        # that belongs to somebody else
        if ! git rev-parse HEAD >/dev/null 2>&1; then export GOFLAGS=-buildvcs=false; fi
        CGO_ENABLED=0 GOTOOLCHAIN=auto "$GO_BIN" build -trimpath \
            -ldflags='-s -w' -o "$TMP_DIR/$BINARY" ./cmd/khaos
    )
    if have strip; then strip "$TMP_DIR/$BINARY"; fi
    "$TMP_DIR/$BINARY" version >&2
}

install_compose() {
    if docker compose version >/dev/null 2>&1; then return; fi
    local machine base name expected directory
    info "Installing Docker Compose"
    machine=x86_64
    if [ "$ARCH" = arm64 ]; then machine=aarch64; fi
    name="docker-compose-linux-$machine"
    base=https://github.com/docker/compose/releases/download/v5.8.1
    download "$base/$name" "$TMP_DIR/docker-compose"
    download "$base/$name.sha256" "$TMP_DIR/compose.sha256"
    expected="$(awk 'NR == 1 {print $1}' "$TMP_DIR/compose.sha256")"
    verify_checksum "$expected" "$TMP_DIR/docker-compose"
    directory="${DOCKER_CONFIG:-$HOME/.docker}/cli-plugins"
    mkdir -p "$directory"
    install -m 0755 "$TMP_DIR/docker-compose" "$directory/docker-compose"
    docker compose version >/dev/null 2>&1 || die "Docker Compose installation failed"
}

install_docker() {
    if have docker; then return; fi
    info "Installing Docker Engine"
    if have apt-get || have dnf; then
        download https://get.docker.com "$TMP_DIR/docker-install.sh"
        root_access
        $SUDO sh "$TMP_DIR/docker-install.sh" >&2
    elif have pacman || have zypper; then
        pkg_install docker docker-buildx docker-compose
    elif have apk; then
        pkg_install docker docker-cli-compose
    else
        die "Docker Engine needs apt, dnf, pacman, zypper, or apk on this Linux host"
    fi
    have docker || die "Docker installation did not provide the docker command"
}

start_docker() {
    if $SUDO docker info >/dev/null 2>&1; then return; fi
    info "Starting the local Docker daemon"
    if have systemctl; then
        $SUDO systemctl enable --now docker
    elif have rc-service; then
        $SUDO rc-update add docker default
        $SUDO rc-service docker start
    else
        die "No supported service manager found for Docker; use a running Linux Docker Engine"
    fi
    local attempt
    for attempt in {1..30}; do
        if $SUDO docker info >/dev/null 2>&1; then return; fi
        if [ "$attempt" -eq 30 ]; then break; fi
        sleep 1
    done
    die "Docker did not become ready within 30 seconds"
}

docker_access() {
    local endpoint user
    if docker info >/dev/null 2>&1; then return; fi
    endpoint="$(docker context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null || true)"
    if [ -n "${DOCKER_HOST:-}${DOCKER_CONTEXT:-}" ] ||
        { [ -n "$endpoint" ] && [ "$endpoint" != unix:///var/run/docker.sock ]; }; then
        die "The selected Docker endpoint is unavailable. Its configuration was preserved: ${DOCKER_HOST:-$endpoint}"
    fi
    root_access
    start_docker
    if [ "$(id -u)" -ne 0 ]; then
        user="$(id -un)"
        warn "Granting $user access to the local Docker socket, which permits administrative container operations"
        if ! have setfacl; then pkg_install acl; fi
        $SUDO usermod -aG docker "$user"
        $SUDO setfacl -m "u:$user:rw" /var/run/docker.sock
    fi
    docker info >/dev/null 2>&1 || die "The current user still cannot reach Docker"
}

path_contains() {
    case ":$START_PATH:" in *":$1:"*) return 0 ;; *) return 1 ;; esac
}

may_link_in() {
    [ -d "$1" ] && [ -w "$1" ] && { [ "$(id -u)" -ne 0 ] || is_ours "$1"; }
}

choose_link_dir() {
    local directory
    if path_contains "$INSTALL_DIR"; then LINK_DIR="$INSTALL_DIR"; return; fi
    local -a candidates
    IFS=: read -r -a candidates <<< "$START_PATH"
    for directory in "${candidates[@]}"; do
        case "$directory" in
            /*)
                if may_link_in "$directory"; then
                    LINK_DIR="$directory"
                    return
                fi
                ;;
        esac
    done
    for directory in /usr/local/bin /usr/bin; do
        if path_contains "$directory" && may_become_root; then
            root_access
            LINK_DIR="$directory"
            return
        fi
    done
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

wire_path() {
    case ":$START_PATH:" in *":$INSTALL_DIR:"*) ok "$INSTALL_DIR already on PATH"; return ;; esac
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

path_hint() {
    local found user caller="${SUDO_USER:-}" tool=sudo terminal="your terminal"
    found="$(PATH="$START_PATH" command -v "$BINARY" || true)"
    if [ "$found" -ef "$INSTALL_DIR/$BINARY" ]; then return; fi
    case ":$START_PATH:" in
        *":$INSTALL_DIR:"*)
            warn "$found comes first on your PATH, so typing $BINARY still runs that one"
            return ;;
    esac
    user="$(id -un 2>/dev/null || true)"
    if [ -z "$caller" ]; then caller="${DOAS_USER:-$user}" tool=doas; fi
    if [ "$caller" != "$user" ] && [ -O "$HOME" ]; then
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

link_in() {
    if [ -w "$1" ]; then
        ln -sfn "$INSTALL_DIR/$BINARY" "$1/$BINARY"
    else
        root_access
        $SUDO ln -sfn "$INSTALL_DIR/$BINARY" "$1/$BINARY"
    fi
}

is_for_everybody() {
    [ "$(id -u)" -eq 0 ] || return 1
    case "$INSTALL_DIR/" in "$HOME"/*) return 1 ;; esac
}

put_in_place() {
    if mkdir -p "$INSTALL_DIR" 2>/dev/null && [ -w "$INSTALL_DIR" ]; then
        NEW_BINARY="$INSTALL_DIR/$BINARY.part"
        install -m 0755 "$TMP_DIR/$BINARY" "$NEW_BINARY" && mv -f "$NEW_BINARY" "$INSTALL_DIR/$BINARY"
    else
        root_access
        umask 022
        $SUDO mkdir -p "$INSTALL_DIR" \
            && $SUDO install -m 0755 "$TMP_DIR/$BINARY" "$INSTALL_DIR/$BINARY.part" \
            && $SUDO mv -f "$INSTALL_DIR/$BINARY.part" "$INSTALL_DIR/$BINARY"
    fi
}

install_binary() {
    local found
    choose_link_dir
    if is_for_everybody; then umask 022; fi
    put_in_place || die "cannot write to $INSTALL_DIR; choose another directory with --prefix"
    if [ -z "$LINK_DIR" ]; then
        wire_path
        "$INSTALL_DIR/$BINARY" version >&2
        ok "Installed $BINARY in $INSTALL_DIR"
        return
    fi
    if ! [ "$LINK_DIR" -ef "$INSTALL_DIR" ]; then
        if [ -e "$LINK_DIR/$BINARY" ] && [ ! -L "$LINK_DIR/$BINARY" ]; then
            die "A different executable already occupies $LINK_DIR/$BINARY; choose that directory with --prefix to update it"
        fi
        link_in "$LINK_DIR"
        wire_path
    fi
    hash -r
    found="$(PATH="$START_PATH" command -v "$BINARY" || true)"
    [ -n "$found" ] || die "The installed command is not discoverable on the original PATH"
    # An earlier run with another --prefix made this link
    if [ -L "$found" ] && ! [ "$found" -ef "$INSTALL_DIR/$BINARY" ]; then link_in "$(dirname "$found")"; fi
    [ "$found" -ef "$INSTALL_DIR/$BINARY" ] ||
        die "Another khaos executable shadows the installation on PATH: $found"
    "$BINARY" version >&2
    ok "Installed $BINARY in $INSTALL_DIR"
}

tell_who_can_run_it() {
    local user caller="${SUDO_USER:-}" tool=sudo
    user="$(id -un 2>/dev/null || true)"
    if [ -z "$caller" ]; then caller="${DOAS_USER:-$user}" tool=doas; fi
    if [ "$caller" = "$user" ] || [ ! -O "$HOME" ]; then return; fi
    case "$INSTALL_DIR" in
        "$HOME"/*) warn "$BINARY is installed for $user only; to use it as $caller, run the installer again without $tool" ;;
    esac
}

footer() {
    printf '\n%s\n' '  Ready:' '    khaos range up' '    khaos catalog' '    khaos' >&2
    printf '\n%s\n' '  Docs: https://github.com/CarterPerez-dev/khaos#readme' >&2
    if [ -n "$SOURCE_DIR" ] && caller_can_open "$SOURCE_DIR" && have go &&
        (cd "$SOURCE_DIR" && just --list) >/dev/null 2>&1; then
        printf '%s\n' "  Checkout: $SOURCE_DIR" '  Recipes: just build, just check, just gate' >&2
    fi
    if [ "$SETUP_DOCKER" -eq 0 ]; then
        warn "Docker setup was skipped by request; experiments need a reachable Linux Docker Engine"
    fi
    if [ -n "$LINK_DIR" ]; then tell_who_can_run_it; else path_hint; fi
}

main() {
    platform
    banner
    if [ -d "$INSTALL_DIR/$BINARY" ]; then
        die "$INSTALL_DIR/$BINARY is a folder; choose another directory with --prefix"
    fi
    make_tmp_dir
    have tar || pkg_install tar
    if ! have sha256sum && ! have shasum; then pkg_install coreutils; fi
    if [ "$BUILD_SOURCE" -eq 1 ] || ! prebuilt; then build_source; fi
    if [ "$SETUP_DOCKER" -eq 1 ]; then
        install_docker
        install_compose
        docker_access
        ok "Docker Engine and Compose are ready"
    fi
    install_binary
    footer
}

parse_args "$@"
leave_the_home_that_sudo_kept GOPATH GOMODCACHE GOCACHE DOCKER_CONFIG
main </dev/null
