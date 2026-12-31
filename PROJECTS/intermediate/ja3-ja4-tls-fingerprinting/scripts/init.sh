#!/usr/bin/env bash
# =============================================================================
# AngelaMos | 2026
# init.sh
# =============================================================================
#
# Names a fresh copy of the project template and gives it random ports
#
# Run once after copying the template. Prompts for a project name, randomizes
# ports, and edits .env, .env.development, .env.example, the compose files, and
# the frontend. sed fails on a file that is missing, and the script ends there.
#
# It does not fit this project: a fresh clone has no .env, so the script ends
# there. With both env files copied from .env.example it changes the default
# ports in compose.yml and dev.compose.yml and the name in package.json, and
# finds nothing else to replace. For new ports there is randomize-ports.sh.

set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# ── prompt ────────────────────────────────────────────────────────────────────
echo ""
read -rp "Project name (kebab-case): " RAW

SLUG="$(echo "$RAW" | tr '[:upper:]' '[:lower:]' | tr ' ' '-' | tr -cd '[:alnum:]-')"
[[ -z "$SLUG" ]] && { echo "Error: empty name" >&2; exit 1; }

TITLE="$(echo "$SLUG" | tr '-' ' ' | python3 -c "import sys; print(sys.stdin.read().strip().title())")"

# ── ports ─────────────────────────────────────────────────────────────────────
mapfile -t ports < <(python3 -c "
import random
for p in random.sample(range(10000, 65001), 4): print(p)
")

PROD_NGINX=${ports[0]}
PROD_FRONTEND=${ports[1]}
DEV_NGINX=${ports[2]}
DEV_FRONTEND=${ports[3]}

echo ""
echo "  slug:            $SLUG"
echo "  title:           $TITLE"
echo "  prod  nginx:     $PROD_NGINX"
echo "  prod  frontend:  $PROD_FRONTEND"
echo "  dev   nginx:     $DEV_NGINX"
echo "  dev   frontend:  $DEV_FRONTEND"
echo ""

# ── .env (prod) ───────────────────────────────────────────────────────────────
sed -i "s|^APP_NAME=.*|APP_NAME=$SLUG|"                         "$DIR/.env"
sed -i "s|^VITE_APP_TITLE=.*|VITE_APP_TITLE=$TITLE|"           "$DIR/.env"
sed -i "s|^NGINX_HOST_PORT=.*|NGINX_HOST_PORT=$PROD_NGINX|"     "$DIR/.env"
sed -i "s|^FRONTEND_HOST_PORT=.*|FRONTEND_HOST_PORT=$PROD_FRONTEND|" "$DIR/.env"
echo "  updated .env"

# ── .env.development ──────────────────────────────────────────────────────────
sed -i "s|^APP_NAME=.*|APP_NAME=$SLUG-dev|"                          "$DIR/.env.development"
sed -i "s|^VITE_APP_TITLE=.*|VITE_APP_TITLE=\"$TITLE (Dev)\"|"       "$DIR/.env.development"
sed -i "s|^NGINX_HOST_PORT=.*|NGINX_HOST_PORT=$DEV_NGINX|"           "$DIR/.env.development"
sed -i "s|^FRONTEND_HOST_PORT=.*|FRONTEND_HOST_PORT=$DEV_FRONTEND|"  "$DIR/.env.development"
echo "  updated .env.development"

# ── .env.example ──────────────────────────────────────────────────────────────
sed -i "s|^APP_NAME=.*|APP_NAME=$SLUG|"                         "$DIR/.env.example"
sed -i "s|^VITE_APP_TITLE=.*|VITE_APP_TITLE=$TITLE|"           "$DIR/.env.example"
sed -i "s|^NGINX_HOST_PORT=.*|NGINX_HOST_PORT=$PROD_NGINX|"     "$DIR/.env.example"
sed -i "s|^FRONTEND_HOST_PORT=.*|FRONTEND_HOST_PORT=$PROD_FRONTEND|" "$DIR/.env.example"
echo "  updated .env.example"

# ── compose.yml ───────────────────────────────────────────────────────────────
sed -i "s|\${APP_NAME:-[a-z0-9-]*}|\${APP_NAME:-$SLUG}|g"                          "$DIR/compose.yml"
sed -i "s|\${NGINX_HOST_PORT:-[0-9]\+}|\${NGINX_HOST_PORT:-$PROD_NGINX}|g"         "$DIR/compose.yml"
echo "  updated compose.yml"

# ── dev.compose.yml ───────────────────────────────────────────────────────────
sed -i "s|\${APP_NAME:-[a-z0-9-]*}|\${APP_NAME:-$SLUG}|g"                          "$DIR/dev.compose.yml"
sed -i "s|\${NGINX_HOST_PORT:-[0-9]\+}|\${NGINX_HOST_PORT:-$DEV_NGINX}|g"          "$DIR/dev.compose.yml"
sed -i "s|\${FRONTEND_HOST_PORT:-[0-9]\+}|\${FRONTEND_HOST_PORT:-$DEV_FRONTEND}|g" "$DIR/dev.compose.yml"
echo "  updated dev.compose.yml"

# ── cloudflared.compose.yml ───────────────────────────────────────────────────
sed -i "s|\${APP_NAME:-[a-z0-9-]*}|\${APP_NAME:-$SLUG}|g" "$DIR/cloudflared.compose.yml"
echo "  updated cloudflared.compose.yml"

# ── frontend/package.json ─────────────────────────────────────────────────────
sed -i "s|\"name\": \".*\"|\"name\": \"$SLUG\"|" "$DIR/frontend/package.json"
echo "  updated frontend/package.json"

# ── frontend/index.html ───────────────────────────────────────────────────────
sed -i "s|Full Stack Template No Auth|$TITLE|g" "$DIR/frontend/index.html"
echo "  updated frontend/index.html"

echo ""
echo "Done. Go build something."
