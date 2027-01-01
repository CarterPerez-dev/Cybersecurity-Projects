#!/usr/bin/env bash
# ©AngelaMos | 2026
# newcomer.sh
#
# Runs in a container of newcomer.dockerfile. Installs the project in /project
# and tries the command in a new terminal and after a new login. Then it does
# the same with the installer piped into bash, if that one clones a repository.
#
# An installer that cannot get everything names what is missing and still ends
# well, so its words are read too. The clone comes from /repositories, which has
# the version under test. The submodule in it comes from GitHub as usual.
#
#   newcomer.sh <installer> <command to try> [options of the installer]

set -euo pipefail

INSTALLER="$1"
TRY="$2"
shift 2
trap 'echo "FAILED: $BASH_COMMAND"' ERR

try() {
    echo "== $TRY, in a new terminal"
    bash -ic "$TRY" < /dev/null
    echo "== $TRY, after a new login"
    bash -lic "$TRY" < /dev/null
}

cp -R /project ~/project
cd ~/project
echo "== an option that does not exist"
if "./$INSTALLER" --no-such-option < /dev/null; then
    echo "FAILED: it does not stop the installer"
    exit 1
fi
echo "== in the folder"
"./$INSTALLER" "$@" < /dev/null 2>&1 | tee ~/said \
    || { echo "FAILED: ./$INSTALLER $*"; exit 1; }
if grep -F "except for what is named above" ~/said; then
    echo "FAILED: something is missing"
    exit 1
fi
cd ~
try

if [ -n "$(ls /repositories)" ]; then
    rm "$(bash -lic "command -v ${TRY%% *}")"
    name="$(basename /repositories/*.git .git)"
    printf '[url "file:///repositories/%s"]\n\tinsteadOf = https://github.com/CarterPerez-dev/%s\n[safe]\n\tdirectory = *\n' \
        "$name" "$name" > .gitconfig
    echo "== piped into bash"
    curl -fsSL "file://$HOME/project/$INSTALLER" | bash -s -- "$@"
    try
fi
