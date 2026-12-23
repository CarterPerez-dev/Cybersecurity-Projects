#!/usr/bin/env bash
# ©AngelaMos | 2026
# validate.sh
#
# Integration test for all 7 collector categories
#
# Runs the credenum binary against the two homes from plant.sh. In the
# exposed home each check names one finding completely: severity, path,
# category (the current section) and description. A scan that finds the
# file but grades it wrong, or counts no keys in it, fails the check. The
# number of findings has to equal the number of checks, so one that
# nobody expected is a failure too. The harmless home must scan clean,
# with nothing above INFO and exit code 0.
#
# The report is flattened to one finding per line, because the image has
# no JSON parser. Exits with code 1 if any check fails.
#
# Usage: validate.sh <directory given to plant.sh>
#
# Connects to:
#   credenum binary         - all 7 collector modules, found on PATH
#   tests/docker/plant.sh   - creates the scanned homes
#   tests/docker/Dockerfile - runs this as the command of the image
#   tests/test_docker.nim   - runs it without Docker

set -euo pipefail

HOMES="$(cd "${1:?usage: validate.sh <directory>}" && pwd)"

RED='\033[0;31m'
GREEN='\033[0;32m'
BOLD='\033[1m'
NC='\033[0m'

PASS=0
FAIL=0
CATEGORY=""

verdict() {
    local label="$1"
    shift
    if "$@"; then
        echo -e "  ${GREEN}+${NC} $label"
        PASS=$((PASS + 1))
    else
        echo -e "  ${RED}x${NC} $label"
        FAIL=$((FAIL + 1))
    fi
}

scan() {
    TARGET="$1"
    STATUS=0
    REPORT="$(credenum --target "$TARGET" --format json)" || STATUS=$?
    FINDINGS="$(tr -s ' \n' ' ' <<< "$REPORT" | sed 's/{ "path": /\n&/g')"
}

section() {
    CATEGORY="$1"
    echo -e "\n${BOLD}[$1]${NC}"
}

reported() {
    grep -qF -- "$1" <<< "$FINDINGS"
}

check() {
    local finding="{ \"path\": \"$TARGET/$2\", \"category\": \"$CATEGORY\","
    finding+=" \"severity\": \"$1\", \"description\": \"$3\","
    verdict "$1 $2: $3" reported "$finding"
}

only_expected_findings() {
    [ "$(grep -c '^{ "path": ' <<< "$FINDINGS")" -eq "$1" ]
}

nothing_above_info() {
    reported '"severity": "info"' && ! grep -qE '"severity": "(low|medium|high|critical)"' <<< "$FINDINGS"
}

credenum --target "$HOMES/exposed" || true

echo -e "\n${BOLD}Validating the exposed home...${NC}"
scan "$HOMES/exposed"

section ssh
check high     .ssh/id_rsa_unprotected   "OpenSSH private key (no passphrase)"
check info     .ssh/id_ed25519_encrypted "OpenSSH private key (passphrase-protected)"
check info     .ssh/id_ecdsa.pem         "ECDSA private key (passphrase-protected)"
check high     .ssh/id_rsa.pk8           "PKCS#8 private key (no passphrase)"
check info     .ssh/config               "SSH config with 2 host entries"
check medium   .ssh/config               "Weak SSH setting: PasswordAuthentication enabled"
check medium   .ssh/config               "Weak SSH setting: StrictHostKeyChecking disabled"
check info     .ssh/authorized_keys      "1 authorized public keys"
check info     .ssh/known_hosts          "1 known hosts"

section cloud
check critical .aws/credentials          "AWS credentials file: 2 profiles, 1 static keys, 1 session keys"
check info     .aws/config               "AWS config: 2 profiles, SSO configured, MFA configured"
check high     .config/gcloud/application_default_credentials.json "GCP application default credentials (service_account)"
check high     .azure/service_principal_entries.json "Azure service principal secret"
check high     .kube/config              "Kubernetes config: 2 contexts, 1 users"

section browser
check medium   .mozilla/firefox/test.default/logins.json "Firefox stored logins database"
check high     .mozilla/firefox/test.default/cookies.sqlite "Firefox cookies database"
check medium   .mozilla/firefox/test.default/key4.db "Firefox key database"
check critical ".config/google-chrome/Default/Login Data" "google-chrome stored login database"

section history
check high     .bash_history             "Secret in shell history (line ~2)"
check medium   .bash_history             "Sensitive command in history (line ~3): curl with authorization"
check medium   .bash_history             "Sensitive command in history (line ~4): sshpass with -p"
check high     .zsh_history              "Secret in shell history (line ~1)"
check critical projects/app/.env         "Environment file: .env"

section keyring
check medium   .local/share/keyrings/login.keyring "GNOME Keyring database"
check medium   .local/share/kwalletd/kdewallet.kwl "KDE Wallet database"
check medium   vault.kdbx                "KeePass database file"
check info     .password-store           "pass (password-store) with 3 entries"
check medium   .config/Bitwarden         "Bitwarden local vault data"
check critical .config/Bitwarden/data.json "Bitwarden vault file"

section git
check critical .git-credentials          "Plaintext Git credential store with 1 entries"
check medium   .gitconfig                "Git credential helper configured: store"
check high     .gitconfig                "GitHub personal access token detected"

section apptoken
check medium   .config/Slack             "Slack desktop session data"
check critical .pgpass                   "PostgreSQL password file with 1 entries"
check critical .my.cnf                   "MySQL configuration (contains password)"
check high     .docker/config.json       "Docker configuration with registry auth tokens"
check critical .netrc                    "Netrc credential file with 1 entries"
check critical .npmrc                    "npm registry authentication token"
check critical .pypirc                   "PyPI configuration (contains credentials)"
check high     .config/gh/hosts.yml      "GitHub CLI OAuth token"
check critical .vault-token              "HashiCorp Vault token"

echo -e "\n${BOLD}[whole scan]${NC}"
verdict "no other findings" only_expected_findings "$((PASS + FAIL))"
verdict "exit code 1" [ "$STATUS" -eq 1 ]

echo -e "\n${BOLD}Validating the harmless home...${NC}\n"
scan "$HOMES/harmless"
verdict "nothing above INFO" nothing_above_info
verdict "exit code 0" [ "$STATUS" -eq 0 ]

echo -e "\n${BOLD}Results: ${GREEN}${PASS} passed${NC}, ${RED}${FAIL} failed${NC}\n"

if [ "$FAIL" -gt 0 ]; then
    echo -e "${RED}VALIDATION FAILED${NC}"
    exit 1
fi

echo -e "${GREEN}ALL CHECKS PASSED${NC}"
