#!/usr/bin/env bash
# ©AngelaMos | 2026
# start-stack.sh
#
# Starts the Compose stack in the current directory and fails unless every
# container stays up and the given page answers. COMPOSE_FILE and
# COMPOSE_ENV_FILES choose another file, as they do for docker compose.
#
# A container without a health check counts as started even if it crashes a
# moment later, so all of them are looked at again after a while. One that has
# done its work and ended with 0 is fine. The page gets minutes to answer,
# because a development backend may still be compiling, and an image is asked for
# again when the registry is down for a moment.
#
#   start-stack.sh <page> [options of docker compose up]

set -euo pipefail

PAGE="${1:?which page has to answer?}"
shift
SECONDS_TO_START=600
SECONDS_TO_SETTLE=10

report() {
    local status=$?
    if [ "$status" -ne 0 ]; then
        docker compose ps --all
        docker compose logs --no-color --tail 60
    fi
}
trap report EXIT

retry() {
    "$@" || { sleep 15; "$@"; } || { sleep 30; "$@"; }
}
retry docker compose pull --quiet --ignore-buildable
retry docker compose build --quiet

docker compose up --detach --wait --wait-timeout "$SECONDS_TO_START" "$@"
curl --silent --show-error --fail --location --output /dev/null \
    --retry 150 --retry-delay 2 --retry-all-errors "$PAGE"

sleep "$SECONDS_TO_SETTLE"
docker compose ps --all --quiet \
    | xargs docker inspect --format '{{.Name}} {{.State.Status}} {{.State.ExitCode}} {{.RestartCount}}' \
    | awk '{ print } ($2 != "running" && $3 != 0) || $4 > 0 { failed = 1 } END { exit failed }'
echo "$PAGE answers"
