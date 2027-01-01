#!/usr/bin/env bash
# ©AngelaMos | 2026
# try-installer.sh
#
# Runs the installer of the project in the current directory on fresh systems,
# as somebody would who has only bash, curl, and sudo. The command has to work
# afterwards. Without a list of systems it takes all of them. The installer gets
# the words in INSTALLER_OPTIONS, and the variable in INSTALLER_SETTING, such as
# CRYPHA_PREBUILT=0.
#
# What an installer would clone from GitHub, it gets in the version under test.
# /tmp is small and runs no program, because many systems keep it in memory and
# hardened ones mount it that way. The systems are built again when a package
# server does not answer, which says nothing about the installer.
#
#   try-installer.sh <command to try> [debian ubuntu fedora arch suse alpine]

set -euo pipefail

TRY="${1:?which command has to work afterwards?}"
shift
if [ $# -eq 0 ]; then set -- debian ubuntu fedora arch suse alpine; fi
read -ra OPTIONS <<< "${INSTALLER_OPTIONS:-}"

SCRIPTS="$(cd "$(dirname "$0")" && pwd)"
INSTALLER=install.sh
if [ ! -f "$INSTALLER" ]; then INSTALLER=scripts/install.sh; fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
BUILD_LOG="$WORK/build.log"
PAUSES_BEFORE_ANOTHER_BUILD=(15 30 60 120)

REPOSITORIES="$WORK/repositories"
mkdir -m 755 "$REPOSITORIES"

name="$(sed -nE -e 's/^REPO_NAME="(.+)"$/\1/p' \
    -e 's#^REPO_URL=.*/CarterPerez-dev/([a-z-]+)\.git.*#\1#p' "$INSTALLER")"
if [ -n "$name" ]; then
    tree="HEAD:$(git rev-parse --show-prefix)"
    if [ "$name" = Cybersecurity-Projects ]; then tree="HEAD^{tree}"; fi
    commit="$(git -c user.name=ci -c user.email=ci@localhost commit-tree -m "under test" "$tree")"
    git init --quiet --bare "$REPOSITORIES/$name.git"
    git push --quiet "$REPOSITORIES/$name.git" "$commit:refs/heads/main"
    git -C "$REPOSITORIES/$name.git" symbolic-ref HEAD refs/heads/main
fi

build_a_fresh() {
    local pause
    for pause in 0 "${PAUSES_BEFORE_ANOTHER_BUILD[@]}"; do
        sleep "$pause"
        if docker build --build-arg SYSTEM="$1" --tag "newcomer-$1" \
            --file "$SCRIPTS/newcomer.dockerfile" "$SCRIPTS" > "$BUILD_LOG" 2>&1; then
            return 0
        fi
        cat "$BUILD_LOG"
    done
    return 1
}

install_on_it() {
    docker run --rm --tmpfs /tmp:size=256m,noexec \
        ${INSTALLER_SETTING:+--env "$INSTALLER_SETTING"} \
        --volume "$PWD:/project:ro" --volume "$REPOSITORIES:/repositories:ro" \
        "newcomer-$1" newcomer.sh "$INSTALLER" "$TRY" "${OPTIONS[@]}"
}

failed=()
for system in "$@"; do
    echo "::group::$system"
    if build_a_fresh "$system" && { install_on_it "$system" || { sleep 15; install_on_it "$system"; }; }; then
        echo "::endgroup::"
        echo "$system: ok"
    else
        echo "::endgroup::"
        echo "$system: FAILED"
        failed+=("$system")
    fi
done
[ ${#failed[@]} -eq 0 ]
