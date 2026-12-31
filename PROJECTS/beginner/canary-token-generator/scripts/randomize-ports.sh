#!/usr/bin/env bash
# =============================================================================
# ©AngelaMos | 2026
# randomize-ports.sh
# =============================================================================
#
# Picks new random host ports and writes them to:
#   .env and compose.override.yml          nginx in the production stack
#   .env.development and dev.compose.yml   nginx and Vite in the dev stack
# A PUBLIC_BASE_URL of http://localhost:<port> follows its nginx port.
#
# A number that stands in one of these files or in compose.yml is drawn again,
# because it can be the port of MySQL or Jaeger. RANDOM is not read in $(...),
# where bash seeds it anew, so that the test can choose the seed.
#
# sed -i.bak does the same on Linux and macOS. A bare -i does not: the sed of
# macOS takes the next argument for the suffix of a backup file.
#
# Connects to:
#   justfile - just ports runs it
#   init.sh - creates the two .env files, which have to be there
#   ports_test.go - runs it on a copy of the files
# =============================================================================

set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

for file in .env .env.development; do
  if [[ ! -f "$DIR/$file" ]]; then
    echo "Error: $file is missing, run 'just init' first" >&2
    exit 1
  fi
done

draw() {
  while
    PORT=$(($1 + RANDOM % 10000))
    grep -qw "$PORT" "$DIR"/{.env,.env.development,*compose*.yml}
  do :; done
}

draw 30000
PROD_NGINX=$PORT
draw 40000
DEV_NGINX=$PORT
draw 50000
DEV_FRONTEND=$PORT

echo "New ports:"
echo "  prod  nginx:    $PROD_NGINX"
echo "  dev   nginx:    $DEV_NGINX"
echo "  dev   frontend: $DEV_FRONTEND"
echo ""

edit() {
  local file="$1"
  shift
  sed -i.bak "$@" "$DIR/$file"
  rm "$DIR/$file.bak"
  echo "  updated $file"
}

edit .env \
  -e "s/^NGINX_HOST_PORT=.*/NGINX_HOST_PORT=$PROD_NGINX/" \
  -e "s|^PUBLIC_BASE_URL=http://localhost:[0-9]*$|PUBLIC_BASE_URL=http://localhost:$PROD_NGINX|"
edit .env.development \
  -e "s/^NGINX_HOST_PORT=.*/NGINX_HOST_PORT=$DEV_NGINX/" \
  -e "s/^FRONTEND_HOST_PORT=.*/FRONTEND_HOST_PORT=$DEV_FRONTEND/" \
  -e "s|^PUBLIC_BASE_URL=http://localhost:[0-9]*$|PUBLIC_BASE_URL=http://localhost:$DEV_NGINX|"
edit compose.override.yml \
  -e "s/NGINX_HOST_PORT:-[0-9]*/NGINX_HOST_PORT:-$PROD_NGINX/g"
edit dev.compose.yml \
  -e "s/NGINX_HOST_PORT:-[0-9]*/NGINX_HOST_PORT:-$DEV_NGINX/g" \
  -e "s/FRONTEND_HOST_PORT:-[0-9]*/FRONTEND_HOST_PORT:-$DEV_FRONTEND/g"

echo ""
echo "Done."
