#!/usr/bin/env bash
# ©AngelaMos | 2026
# demo.sh
#
# The full demo: real services in Docker, and one credential for each rotator
#
#   docker/demo/demo.sh up           start the services and prepare them
#   docker/demo/demo.sh cre <args>   run cre against them, for example: cre run
#   docker/demo/demo.sh check        wait until every rotator has done its work, then verify the log
#
# demo_cre replaces the shell that calls it, so that a signal meant for cre
# reaches it. Where the script has to go on afterwards, it calls demo_cre in a
# subshell. The keys in there protect nothing but the demo. They must not
# change, because a second run goes on with the database of the first.
#
# Connects to:
#   cre_demo.cr - becomes bin/cre-demo
#   docker-compose.yml - has the four services
#   seed.sql - puts the four credentials into the database
#   justfile - demo-full, demo-full-check and demo-cre call it, no other recipe

set -euo pipefail
cd "$(dirname "$0")/../.."

FILES="$PWD/tmp/demo"
EVERY_ROTATOR="AwsSecretsmgr EnvFile GithubPat VaultDynamic"

compose() { docker compose -f docker/docker-compose.yml "$@"; }

demo_cre() {
    local postgres localstack vault github
    postgres="$(compose port postgres 5432)"
    localstack="$(compose port localstack 4566)"
    vault="$(compose port vault 8200)"
    github="$(compose port fake-github 7000)"
    exec env -u TELEGRAM_TOKEN -u AWS_SESSION_TOKEN \
        DATABASE_URL="postgres://cre:cre@$postgres/cre" \
        CRE_HMAC_KEY_HEX=1111111111111111111111111111111111111111111111111111111111111111 \
        CRE_KEK_HEX=2222222222222222222222222222222222222222222222222222222222222222 \
        CRE_SIGNING_KEY_HEX=3333333333333333333333333333333333333333333333333333333333333333 \
        AWS_ENDPOINT="http://$localstack" \
        AWS_REGION=us-east-1 AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test \
        VAULT_ADDR="http://$vault" VAULT_TOKEN=dev-root-token \
        GITHUB_API_BASE="http://$github" GITHUB_TOKEN=ghp_admin_fake \
        bin/cre-demo "$@"
}

build() {
    shards check > /dev/null 2>&1 || shards install
    mkdir -p bin
    crystal build docker/demo/cre_demo.cr -o bin/cre-demo
}

prepare_files() {
    mkdir -p "$FILES"
    [ -e "$FILES/app.env" ] || printf 'API_KEY=first\nLOG_LEVEL=info\n' > "$FILES/app.env"
    touch "$FILES/database-login.json" "$FILES/github-token"
}

prepare_aws() {
    compose exec -T localstack sh -e <<'SH'
aws() { awslocal --region us-east-1 secretsmanager "$@"; }
aws describe-secret --secret-id cre-demo/signing-key > /dev/null 2>&1 ||
    aws create-secret --name cre-demo/signing-key --secret-string first > /dev/null
SH
}

prepare_vault() {
    compose exec -T vault sh -e <<'SH'
vault secrets list | grep -q '^database/' || vault secrets enable database
vault write database/config/demo \
    plugin_name=postgresql-database-plugin allowed_roles=app \
    connection_url='postgresql://{{username}}:{{password}}@postgres:5432/cre?sslmode=disable' \
    username=cre password=cre
vault write database/roles/app db_name=demo default_ttl=1h max_ttl=24h \
    creation_statements="CREATE ROLE \"{{name}}\" LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';"
SH
}

prepare_database() {
    (demo_cre migrate)
    compose exec -T postgres psql -q -v ON_ERROR_STOP=1 -v dir="$FILES" -U cre -d cre < docker/demo/seed.sql
}

up() {
    compose up -d --wait
    build
    prepare_files
    prepare_aws
    prepare_vault
    prepare_database
}

completed_rotators() {
    compose exec -T postgres psql -U cre -d cre -Atc \
        "SELECT string_agg(DISTINCT rotator_kind, ' ' ORDER BY rotator_kind) FROM rotations WHERE state = 'Completed'"
}

check() {
    (demo_cre run --interval=2) &
    local daemon=$! completed=""
    trap 'kill "$daemon" 2> /dev/null || true' EXIT
    for _ in $(seq 30); do
        completed="$(completed_rotators)"
        [ "$completed" = "$EVERY_ROTATOR" ] && break
        sleep 2
    done
    kill "$daemon"
    wait "$daemon"
    trap - EXIT

    echo "rotators that completed a rotation: ${completed:-none}"
    [ "$completed" = "$EVERY_ROTATOR" ]
    (demo_cre audit public-key) > "$FILES/public-key.hex"
    (demo_cre audit verify --public-key="$FILES/public-key.hex")
}

case "${1:-}" in
    up)    up ;;
    cre)   shift; demo_cre "$@" ;;
    check) up; check ;;
    *)     echo "usage: docker/demo/demo.sh up | cre <args> | check" >&2; exit 64 ;;
esac
