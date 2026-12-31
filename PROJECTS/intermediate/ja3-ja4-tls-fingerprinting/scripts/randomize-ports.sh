#!/usr/bin/env bash
# =============================================================================
# ©AngelaMos | 2026
# randomize-ports.sh
# =============================================================================
#
# Gives the production and the development stack new host ports
#
# They go into .env and .env.development, which start as copies of .env.example if
# they are missing. Each port comes from a range of its own, so no two are equal. A
# setting is replaced where it stands, commented out or not, and the other lines stay.
#
# Connects to:
#   justfile - just ports and just init run it
#   compose.yml, dev.compose.yml - take their host ports from the two env files
#   stacks.rs - tests both recipes on a copy

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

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
