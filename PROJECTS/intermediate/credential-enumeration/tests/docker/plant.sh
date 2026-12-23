#!/usr/bin/env bash
# ©AngelaMos | 2026
# plant.sh
#
# Creates the two homes that validate.sh scans
#
# exposed holds credentials of all 7 categories, some readable by every
# user (0644), some by the group (0640) and some private (0600). harmless
# holds files of the same tools without a credential in them, all of them
# readable by every user, and must not produce a warning. The SSH keys
# come from ssh-keygen. Every other secret is made up.
#
# Usage: plant.sh <directory>
#
# Connects to:
#   tests/docker/validate.sh - expects exactly these files
#   tests/docker/Dockerfile  - runs this while the image is built
#   tests/test_docker.nim    - runs both scripts without Docker

set -euo pipefail
umask 022

HOMES="${1:?usage: plant.sh <directory>}"

plant() {
    local mode="$1"
    local file="$TARGET/$2"
    mkdir -p "$(dirname "$file")"
    cat > "$file"
    chmod "$mode" "$file"
}

empty() {
    plant "$1" "$2" < /dev/null
}

new_home() {
    TARGET="$HOMES/$1"
    mkdir -p "$TARGET/.ssh"
    chmod 0755 "$HOMES" "$TARGET"
    chmod 0700 "$TARGET/.ssh"
}

key() {
    local mode="$1"
    local file="$TARGET/.ssh/$2"
    shift 2
    ssh-keygen -q -C "bob@example.com" -f "$file" "$@"
    rm "$file.pub"
    chmod "$mode" "$file"
}

new_home exposed

key 0644 id_rsa_unprotected -t rsa -b 2048 -N ""
key 0600 id_ed25519_encrypted -t ed25519 -N "correct horse"
key 0600 id_ecdsa.pem -t ecdsa -m PEM -N "correct horse"
key 0600 id_rsa.pk8 -t rsa -b 2048 -m PKCS8 -N ""

plant 0644 .ssh/config <<'EOF'
Host bastion
    HostName bastion.example.com
    PasswordAuthentication yes

Host=lab
    StrictHostKeyChecking=off

Host *
    ServerAliveInterval 60
EOF
plant 0644 .ssh/authorized_keys <<'EOF'
# laptop
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeFakeFakeFakeFakeFakeFakeFakeFakeFakeFake bob@laptop
EOF
plant 0644 .ssh/known_hosts <<'EOF'
bastion.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeFakeFakeFakeFakeFakeFakeFakeFakeFakeFake
EOF

plant 0644 .aws/credentials <<'EOF'
[default]
aws_access_key_id = AKIAIOSFODNN7EXAMPLE
aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY

[ci]
aws_access_key_id = ASIAIOSFODNN7EXAMPLE
aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
aws_session_token = FAKESESSIONTOKEN
EOF
plant 0644 .aws/config <<'EOF'
[default]
region = eu-west-1

[profile admin]
sso_session = corp
mfa_serial = arn:aws:iam::123456789012:mfa/bob
EOF
plant 0600 .config/gcloud/application_default_credentials.json <<'EOF'
{"type": "service_account", "project_id": "demo", "private_key": "FAKE"}
EOF
plant 0600 .azure/service_principal_entries.json <<'EOF'
[{"client_id": "app", "tenant": "demo", "client_secret": "FAKE"}]
EOF
plant 0600 .kube/config <<'EOF'
apiVersion: v1
kind: Config
contexts:
- context:
    cluster: dev
    user: admin
  name: dev
- context:
    cluster: prod
    user: admin
  name: prod
users:
- name: admin
  user:
    token: FAKETOKEN
EOF

plant 0600 .mozilla/firefox/profiles.ini <<'EOF'
[Profile0]
Name=default
IsRelative=1
Path=test.default
EOF
empty 0600 .mozilla/firefox/test.default/logins.json
empty 0640 .mozilla/firefox/test.default/cookies.sqlite
empty 0600 .mozilla/firefox/test.default/key4.db
empty 0644 ".config/google-chrome/Default/Login Data"

plant 0600 .bash_history <<'EOF'
ls -la
export API_KEY=sk-FAKE-0123456789
curl -H "Authorization: Bearer FAKETOKEN" https://api.example.com
sshpass -p 'hunter2' ssh deploy@prod.example.com
EOF
plant 0600 .zsh_history <<'EOF'
: 1767225600:0;PGPASSWORD=hunter2 psql -h prod.example.com
EOF
plant 0644 projects/app/.env <<'EOF'
DB_PASSWORD=hunter2
EOF

empty 0600 .local/share/keyrings/login.keyring
empty 0600 .local/share/kwalletd/kdewallet.kwl
empty 0600 .local/share/kwalletd/kdewallet.salt
empty 0600 vault.kdbx
empty 0600 .password-store/mail.gpg
empty 0600 .password-store/work/vpn.gpg
empty 0600 .password-store/work/aws/root.gpg
empty 0644 .config/Bitwarden/data.json

plant 0644 .git-credentials <<'EOF'
https://bob:hunter2@git.example.com
EOF
plant 0600 .gitconfig <<'EOF'
[credential]
	helper = store
[url "https://ghp_FAKEFAKEFAKE@github.com/"]
	insteadOf = https://github.com/
EOF

empty 0600 .config/Slack/Cookies
plant 0644 .pgpass <<'EOF'
db.example.com:5432:app:bob:hunter2
EOF
plant 0644 .my.cnf <<'EOF'
[client]
password = hunter2
EOF
plant 0600 .docker/config.json <<'EOF'
{"auths": {"registry.example.com": {"auth": "Ym9iOmh1bnRlcjI="}}}
EOF
plant 0644 .netrc <<'EOF'
machine example.com login bob password hunter2
EOF
plant 0644 .npmrc <<'EOF'
//registry.npmjs.org/:_authToken=npm_FAKE
EOF
plant 0644 .pypirc <<'EOF'
[pypi]
username = __token__
password = pypi-FAKE
EOF
plant 0600 .config/gh/hosts.yml <<'EOF'
github.com:
    oauth_token: gho_FAKE
    user: bob
EOF
plant 0644 .vault-token <<'EOF'
hvs.FAKE
EOF

chmod 0755 "$TARGET/.config/Bitwarden" "$TARGET/.config/Slack"

new_home harmless

plant 0644 .ssh/config <<'EOF'
Host bastion
    StrictHostKeyChecking accept-new
EOF
plant 0644 .aws/credentials <<'EOF'
[default]
region = eu-west-1
EOF
plant 0644 .bash_history <<'EOF'
export GITHUB_TOKEN=$(gh auth token)
grep "API_KEY=" .env
mysql -u root -p production_db
docker run -d --name mysql -p 3306:3306 mysql:8
EOF
plant 0644 .gitconfig <<'EOF'
[credential]
	helper = cache
EOF
plant 0644 .docker/config.json <<'EOF'
{}
EOF
plant 0644 .config/gh/hosts.yml <<'EOF'
github.com:
    git_protocol: https
    user: bob
EOF
plant 0644 .npmrc <<'EOF'
//registry.npmjs.org/:_authToken=${NPM_TOKEN}
EOF
plant 0644 .netrc <<'EOF'
machine example.com login bob
EOF
plant 0644 .pgpass <<'EOF'
# hostname:port:database:username:password
EOF
