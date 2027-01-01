#!/usr/bin/env bash
# =============================================================================
# ©AngelaMos | 2026
# randomize-ports.sh
# =============================================================================
# Gives the production and the development stack new host ports, in .env and
# .env.development. Each port comes from a range of its own, so no two are equal.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

# set_value FILE NAME VALUE: replaces a setting, commented out or not, or adds it
set_value() {
  local file="$1" name="$2" value="$3" line content="" found=0
  while IFS= read -r line || [[ -n "$line" ]]; do
    if [[ "$line" == "$name="* || "$line" == "#$name="* ]]; then
      (( found )) && continue
      line="$name=$value" found=1
    fi
    content+="$line"$'\n'
  done < "$file"
  (( found )) || content+="$name=$value"$'\n'
  printf '%s' "$content" > "$file"
  echo "  $file: $name=$value"
}

[[ -f .env ]] || cp .env.example .env
[[ -f .env.development ]] || cp .env.example .env.development

echo "New ports:"
set_value .env             NGINX_HOST_PORT    $((30000 + RANDOM % 10000))
set_value .env.development NGINX_HOST_PORT    $((40000 + RANDOM % 10000))
set_value .env.development FRONTEND_HOST_PORT $((50000 + RANDOM % 10000))
