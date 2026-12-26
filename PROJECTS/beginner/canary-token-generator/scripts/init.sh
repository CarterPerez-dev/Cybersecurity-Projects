#!/usr/bin/env bash
# =============================================================================
# ©AngelaMos | 2026
# init.sh
# =============================================================================
# Idempotent setup helper.
#   1. Copies .env.example -> .env (production) if .env is missing
#   2. Writes .env.development (dev stack) if it is missing
#   3. Generates POSTGRES_PASSWORD, OPERATOR_TOKEN and WEBHOOK_HMAC_SECRET if
#      their values are blank
#   4. Creates data/ and, when MAXMIND_ACCOUNT_ID + MAXMIND_LICENSE_KEY are set,
#      downloads the GeoLite2 City and ASN databases into it
#
# Safe to run repeatedly: skips already-set values and existing databases.
# =============================================================================

set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="$DIR/.env"
DEV_ENV_FILE="$DIR/.env.development"
EXAMPLE_FILE="$DIR/.env.example"
DATA_DIR="$DIR/data"

# ── ensure .env exists ────────────────────────────────────────────────────────
if [[ ! -f "$ENV_FILE" ]]; then
    if [[ ! -f "$EXAMPLE_FILE" ]]; then
        echo "Error: $EXAMPLE_FILE missing — cannot bootstrap .env" >&2
        exit 1
    fi
    cp "$EXAMPLE_FILE" "$ENV_FILE"
    echo "  created .env from .env.example"
fi

# ── ensure .env.development exists ────────────────────────────────────────────
if [[ ! -f "$DEV_ENV_FILE" ]]; then
    cat > "$DEV_ENV_FILE" <<'EOF'
# Settings for the dev stack (just dev-up). Any variable dev.compose.yml reads
# can be set here. Trigger URLs use http://localhost:<NGINX_HOST_PORT> unless
# PUBLIC_BASE_URL says otherwise.
NGINX_HOST_PORT=58495
FRONTEND_HOST_PORT=15723
JAEGER_UI_PORT=55441
MYSQL_HOST_PORT=43306
POSTGRES_DEV_PORT=5447
REDIS_DEV_PORT=6022
OPERATOR_TOKEN=
WEBHOOK_HMAC_SECRET=
EOF
    echo "  created .env.development"
fi

# ── secret generator ──────────────────────────────────────────────────────────
read_var() {
    grep -E "^$2=" "$1" | head -1 | cut -d= -f2- || true
}

gen_secret() {
    local file="$1" key="$2"
    local name="${file##*/}"

    if [[ -z "$(read_var "$file" "$key")" ]]; then
        local newval
        newval="$(openssl rand -hex 32)"
        if grep -qE "^${key}=" "$file"; then
            # BSD sed, which macOS has, needs the suffix, and needs it attached
            sed -i.bak "s|^${key}=.*|${key}=${newval}|" "$file"
            rm "$file.bak"
        else
            printf '\n%s=%s\n' "$key" "$newval" >> "$file"
        fi
        echo "  generated $key in $name"
    else
        echo "  $key already set in $name, skipping"
    fi
}

gen_secret "$ENV_FILE" POSTGRES_PASSWORD
gen_secret "$ENV_FILE" OPERATOR_TOKEN
gen_secret "$ENV_FILE" WEBHOOK_HMAC_SECRET
gen_secret "$DEV_ENV_FILE" OPERATOR_TOKEN
gen_secret "$DEV_ENV_FILE" WEBHOOK_HMAC_SECRET

# ── geoip databases ───────────────────────────────────────────────────────────
# Both stacks mount this directory. Docker would create a missing one as root,
# and then nothing could be downloaded into it later.
mkdir -p "$DATA_DIR"

ACCT="$(read_var "$ENV_FILE" MAXMIND_ACCOUNT_ID)"
KEY="$(read_var "$ENV_FILE" MAXMIND_LICENSE_KEY)"

fetch_geolite() {
    local edition="$1"
    mkdir "$TMP_DIR/$edition"
    curl -sSfL -u "$ACCT:$KEY" \
        "https://download.maxmind.com/geoip/databases/$edition/download?suffix=tar.gz" \
        -o "$TMP_DIR/$edition.tar.gz" &&
        tar -xzf "$TMP_DIR/$edition.tar.gz" -C "$TMP_DIR/$edition" --strip-components=1 &&
        mv "$TMP_DIR/$edition/$edition.mmdb" "$DATA_DIR/"
}

if [[ -n "$ACCT" && -n "$KEY" ]]; then
    TMP_DIR="$(mktemp -d)"
    trap 'rm -rf "$TMP_DIR"' EXIT
    for edition in GeoLite2-City GeoLite2-ASN; do
        if [[ -f "$DATA_DIR/$edition.mmdb" ]]; then
            echo "  $edition.mmdb already present, skipping"
        elif fetch_geolite "$edition"; then
            echo "  downloaded $edition.mmdb to data/, used from the next start of the backend"
        else
            echo "  Warning: no $edition.mmdb (check MAXMIND_ACCOUNT_ID and MAXMIND_LICENSE_KEY)" >&2
        fi
    done
else
    echo "  MaxMind credentials not set in .env — geolocation will be disabled"
fi

# ── done ──────────────────────────────────────────────────────────────────────
DEV_PORT="$(read_var "$DEV_ENV_FILE" NGINX_HOST_PORT)"
echo ""
echo "Setup complete."
echo "  Development: 'just dev-up', then open http://localhost:${DEV_PORT:-58495}"
echo "  Production:  edit .env to set PUBLIC_BASE_URL + Turnstile keys, then 'just up'"
