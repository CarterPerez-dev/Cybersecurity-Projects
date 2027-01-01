#!/usr/bin/env bash
# ©AngelaMos | 2026
# stub_tool.sh
#
# Stands in for every outside tool that install.sh and uninstall.sh call. The
# tests link it onto a bare PATH under each tool's name. It logs who called it,
# from where and with what, and changes nothing outside the test's own folder.
# As sudo or doas it logs nothing. It runs the command with STUB_USER=root, and
# a stand-in that is called that way logs root as the one who called it.

set -euo pipefail

tool="${0##*/}"
bin="${0%/*}"
user="${STUB_USER:-learner}"

if [ "$tool" = sudo ] || [ "$tool" = doas ]; then
    path="${PATH%:/usr/sbin:/sbin}"
    if [ "$tool" = sudo ] || [ "$path" != "$PATH" ]; then path+=":$STUB_DIR/sbin"; fi
    kept="$(cat "$STUB_DIR/kept-by-sudo")"
    exec env -i ${kept:+"$kept=${!kept}"} PATH="$path" STUB_DIR="$STUB_DIR" STUB_USER=root "$@"
fi

settings=""
for variable in NGINX_HOST_PORT DOCKER_CONFIG BUILDX_CONFIG "${!COMPOSE_@}"; do
    if [ -n "${!variable:-}" ]; then settings+="$variable=${!variable} "; fi
done
read_from=""
if [[ "$*" == *" -f - "* ]]; then read_from=" < $(grep -m 1 '^name: ' | tr -d '\r')"; fi
printf '%s|%s|%s%s %s%s\n' "$user" "$PWD" "$settings" "$tool" "$*" "$read_from" >> "$STUB_DIR/log"

read_a_file_in() {
    if [[ "$bin" == */snap/bin && "$1" != "${STUB_DIR%/*}"/home/[!.]* \
        && "$1" != "$(cat "$STUB_DIR/snap-opens")" ]]; then
        echo "open $1/compose.yml: permission denied" >&2
        exit 1
    fi
}

keep_the_state_of_the_build() {
    if [ -z "${HOME:-}" ]; then return; fi
    mkdir -p "$HOME/.docker/buildx"
    echo "$user" > "$HOME/.docker/buildx/activity"
}

ask_daemon() {
    local state
    state="$(cat "$STUB_DIR/daemon")"
    if [ "$state" = starting ]; then echo root-only > "$STUB_DIR/daemon"; fi
    case "$state" in
        stopped|starting)
            echo "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?" >&2
            exit 1 ;;
        root-only)
            if [ "$user" != root ]; then
                echo "permission denied while trying to connect to the Docker daemon socket at unix:///var/run/docker.sock" >&2
                exit 1
            fi ;;
    esac
}

install_package() {
    local packages
    case "$1" in
        git) if [ "$(cat "$STUB_DIR/network")" = up ]; then cp -P "$0" "$bin/git"; fi ;;
        docker|docker.io|docker-cli|moby-engine)
            packages="$(cat "$STUB_DIR/docker-packages")"
            if [[ " $packages " != *" $1 "* ]]; then
                echo "there is no package called $1" >&2
                exit 1
            fi
            if [ "$1" != "${packages##* }" ]; then return; fi
            cp -P "$0" "$bin/docker"
            echo stopped > "$STUB_DIR/daemon" ;;
        docker-buildx) ;;
        docker-*)
            if [ "$1" != "$(cat "$STUB_DIR/compose-package")" ]; then
                echo "there is no package called $1" >&2
                exit 1
            fi
            echo installed > "$STUB_DIR/compose" ;;
    esac
}

clone() {
    local options="$*" folder="${!#}/PROJECTS/advanced/rveng"
    if [ ! -d "$PWD" ] || [ -e "${!#}" ]; then exit 128; fi
    if [[ "$options" == *" --sparse "* ]]; then
        if [ "$(cat "$STUB_DIR/sparse-clones")" = refused ]; then exit 129; fi
    else
        mkdir -p "${!#}/PROJECTS/beginner"
    fi
    mkdir -p "${!#}/.git"
    if [ "$(cat "$STUB_DIR/repository")" = renamed ]; then return; fi
    mkdir -p "$folder"
    cp "$STUB_DIR/rveng/compose.yml" "$folder"
    if [ "$(cat "$STUB_DIR/network")" = down ]; then exit 128; fi
    cp -R "$STUB_DIR/rveng" "${!#}/PROJECTS/advanced"
    if [[ "$(cat "$STUB_DIR/line-ends")" == converted && "$options" != *" core.autocrlf=false "* ]]; then
        printf 'name: rveng\r\n' > "$folder/compose.yml"
    fi
}

take_the_ctrl_c() {
    if [ "$(cat "$STUB_DIR/ctrl-c")" = pressed ]; then
        trap '' INT
        kill -INT 0
    fi
}

print_docker_script() {
    cat "$STUB_DIR/docker-script"
    printf 'cp -P "%s" "%s"\necho root-only > "%s"\n' "$0" "$bin/docker" "$STUB_DIR/daemon"
}

show_candidates() {
    local name version word=Installationskandidat
    if ! grep -q '|apt-get update' "$STUB_DIR/log"; then return; fi
    if [ "${LC_ALL:-}" = C ]; then word=Candidate; fi
    while read -r name version || [ -n "$name" ]; do
        if [[ " $* " == *" $name "* ]]; then
            printf '%s:\n  Installed: (none)\n  %s: %s\n' "$name" "$word" "$version"
        fi
    done < "$STUB_DIR/compose-candidates"
}

case "$tool $*" in
    "docker --version") cat "$STUB_DIR/engine" ;;
    "docker compose version") [ "$(cat "$STUB_DIR/compose")" = installed ] ;;
    "docker compose config -q") read_a_file_in "$PWD" ;;
    "docker compose up "*)
        read_a_file_in "$PWD"
        ask_daemon
        keep_the_state_of_the_build
        exit "$(cat "$STUB_DIR/up-status")" ;;
    "docker compose -f - down "*) ask_daemon; exit "$(cat "$STUB_DIR/down-status")" ;;
    "docker compose -f "*) read_a_file_in "${3%/*}"; ask_daemon ;;
    "docker "*) ask_daemon ;;
    "just "*) [ "$(cat "$STUB_DIR/just")" = new ] ;;
    "id -u") if [ "$user" = root ]; then echo 0; else cat "$STUB_DIR/uid"; fi ;;
    "id -un") echo "$user"; [[ "$user" != [0-9]* ]] ;;
    "id UNKNOWN") exit 1 ;;
    "stat -Lc %U "*) cat "$STUB_DIR/owner" ;;
    "uname -s") cat "$STUB_DIR/system" ;;
    "usermod "*) [ "$(cat "$STUB_DIR/usermod")" = there ] ;;
    "systemctl start docker") echo root-only > "$STUB_DIR/daemon" ;;
    "rc-service docker start"|"snap start docker") echo starting > "$STUB_DIR/daemon" ;;
    "git clone "*) clone "$@" ;;
    "git -C "*" sparse-checkout set "*)
        [ "$(cat "$STUB_DIR/sparse-clones")" != unfinished ] ;;
    "git -C "*" pull --ff-only "*)
        [ "$(cat "$STUB_DIR/network")" = up ]
        touch "$2/PROJECTS/advanced/rveng/newer" ;;
    "apt-cache policy "*) show_candidates "$@" ;;
    "dnf -q list docker") [ "$(cat "$STUB_DIR/docker-packages")" = docker ] ;;
    "apt-get "*|"dnf "*|"pacman "*|"zypper "*|"apk "*|"brew "*)
        echo "Reading package lists..."
        for word in "$@"; do install_package "$word"; done
        take_the_ctrl_c
        exit "$(cat "$STUB_DIR/package-status")" ;;
    "curl -fsSL -w  https://get.docker.com") print_docker_script ;;
    "wget -qO "*" https://get.docker.com") print_docker_script > "$2" ;;
    "curl "*/api/challenges|"wget -q -O /dev/null "*/api/challenges)
        [[ "$*" == *" http://127.0.0.1:"* && "$(cat "$STUB_DIR/app")" == answering ]] ;;
    "rm "*)
        kill $$
        PATH=/usr/bin:/bin
        exec rm "$@" ;;
esac
