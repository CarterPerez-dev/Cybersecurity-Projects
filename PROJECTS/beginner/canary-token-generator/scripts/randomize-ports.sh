#!/usr/bin/env bash
# =============================================================================
# ©AngelaMos | 2026
# randomize-ports.sh
# =============================================================================
# Picks new random host ports and writes them to:
#   .env and compose.override.yml          nginx in the production stack
#   .env.development and dev.compose.yml   nginx and Vite in the dev stack
# A PUBLIC_BASE_URL of http://localhost:<port> follows its nginx port.
# =============================================================================

set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

for file in .env .env.development; do
  if [[ ! -f "$DIR/$file" ]]; then
    echo "Error: $file is missing, run 'just init' first" >&2
    exit 1
  fi
done

# Each port has a range of its own, so no two can be the same
PROD_NGINX=$((30000 + RANDOM % 10000))
DEV_NGINX=$((40000 + RANDOM % 10000))
DEV_FRONTEND=$((50000 + RANDOM % 10000))

echo "New ports:"
echo "  prod  nginx:    $PROD_NGINX"
echo "  dev   nginx:    $DEV_NGINX"
echo "  dev   frontend: $DEV_FRONTEND"
echo ""

# BSD sed, which macOS has, takes the argument after a bare -i for the suffix.
# With the suffix attached, GNU and BSD sed do the same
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
