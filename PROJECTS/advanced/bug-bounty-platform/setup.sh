#!/usr/bin/env bash
# =============================================================================
# ©AngelaMos | 2026
# setup.sh
# =============================================================================
# Writes .env from .env.example and fills in the secrets that are blank or missing
# Safe to run again: a value that is already set is kept
# =============================================================================

set -euo pipefail
umask 077

cd "$(dirname "${BASH_SOURCE[0]}")"

SECRETS=(SECRET_KEY POSTGRES_PASSWORD REDIS_PASSWORD)
SECRET_BYTES=32

# Compose also accepts "export NAME=", "NAME =" and "NAME:". A line that is not recognized
# here gets a new secret below it, which replaces a password that is in use
EXPORT="^[[:space:]]*(export[[:space:]]+)?"
ASSIGN="[[:space:]]*[=:]"
NOTHING="[[:space:]]*(\"\"|'')?([[:space:]]+#.*)?[[:space:]]*$"

source=.env.example
[[ -f .env ]] && source=.env

trap 'rm -f .new.env' EXIT
exec 3> .new.env

generate() {
    local secret
    secret="$(openssl rand -hex "$SECRET_BYTES")"
    echo "$1=$secret" >&3
    echo "Generated $1"
}

while IFS= read -r line || [[ -n "$line" ]]; do
    for name in "${SECRETS[@]}"; do
        if [[ "$line" =~ $EXPORT$name$ASSIGN$NOTHING ]]; then
            generate "$name"
            continue 2
        fi
    done
    printf '%s\n' "$line" >&3
done < "$source"

for name in "${SECRETS[@]}"; do
    if ! grep -Eq "$EXPORT$name$ASSIGN" .new.env; then
        generate "$name"
    fi
done

mv .new.env .env
echo ".env is ready"
