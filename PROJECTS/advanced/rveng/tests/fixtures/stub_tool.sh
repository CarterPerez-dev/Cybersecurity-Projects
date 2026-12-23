#!/usr/bin/env bash
# ©AngelaMos | 2026
# stub_tool.sh
#
# Stands in for every outside tool that install.sh and uninstall.sh call. The
# tests link it onto a bare PATH under each tool's name. It logs who called it,
# from where and with what, and changes nothing outside the test's own folder.

set -euo pipefail

tool="${0##*/}"
bin="${0%/*}"
user="${STUB_USER:-learner}"

if [ "$tool" = sudo ]; then
    exec env -i PATH="$PATH" STUB_DIR="$STUB_DIR" STUB_USER=root "$@"
fi

settings=""
for variable in NGINX_HOST_PORT "${!COMPOSE_@}"; do
    if [ -n "${!variable:-}" ]; then settings+="$variable=${!variable} "; fi
done
printf '%s|%s|%s%s %s\n' "$user" "$PWD" "$settings" "$tool" "$*" >> "$STUB_DIR/log"

ask_daemon() {
    case "$(cat "$STUB_DIR/daemon")" in
        stopped)
            echo "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?" >&2
            exit 1 ;;
        root-only)
            if [ "$user" != root ]; then
                echo "permission denied while trying to connect to the Docker daemon socket at unix:///var/run/docker.sock" >&2
                exit 1
            fi ;;
    esac
}

case "$tool $*" in
    "docker --version") echo "Docker version 28.5.1, build e180ab8" ;;
    "docker compose version") ;;
    "docker "*" up "*) ask_daemon; exit "$(cat "$STUB_DIR/up-status")" ;;
    "docker "*" down "*) ask_daemon; exit "$(cat "$STUB_DIR/down-status")" ;;
    "docker "*) ask_daemon ;;
    "id -u") echo 1000 ;;
    "id "*) echo learner ;;
    "systemctl start docker") echo root-only > "$STUB_DIR/daemon" ;;
    "git clone "*)
        mkdir -p "${!#}/.git" "${!#}/PROJECTS/advanced"
        cp -R "$STUB_DIR/rveng" "${!#}/PROJECTS/advanced/rveng" ;;
    "apt-get "*)
        echo "Reading package lists..."
        if [ "${!#}" = git ]; then cp -P "$0" "$bin/git"; fi ;;
    "curl "*" https://get.docker.com -o "*)
        printf 'cp -P "%s" "%s"\necho root-only > "%s"\n' "$0" "$bin/docker" "$STUB_DIR/daemon" > "${!#}" ;;
    "curl "*/api/challenges)
        [[ "$*" == *" http://127.0.0.1:"* && "$(cat "$STUB_DIR/app")" == answering ]] ;;
esac
