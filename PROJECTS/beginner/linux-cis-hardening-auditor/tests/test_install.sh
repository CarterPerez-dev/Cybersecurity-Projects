#!/usr/bin/env bash
# ©AngelaMos | 2026
# test_install.sh
#
# Tests for the installer
#
# Runs install.sh from a copy of the project into a temporary PREFIX and
# uses the installed command the way a user would: from another
# directory, and after the copy it was installed from is gone. Also
# checks that asking for help or mistyping an option installs nothing,
# that installing again leaves no old files behind, that sudo is used
# only when PREFIX is not writable, that a run without a terminal
# neither stops at the offer to install shellcheck nor takes its stdin
# for an answer, and that the installer fails when Bash is too old or
# the installed command cannot start. sudo is always a stand-in that
# only writes down its arguments, so no test can gain privileges.
#
# Connects to:
#   install.sh            - installer under test
#   tests/test_helpers.sh - setup_test_root, stub_command,
#                            assert_equals, assert_contains,
#                            assert_missing

_copy_project() {
    mkdir -p "${TEST_ROOT}/clone"
    cp -R "${PROJECT_DIR}/install.sh" "${PROJECT_DIR}/src" "${TEST_ROOT}/clone"
    stub_command shellcheck "exit 0"
    stub_command sudo "echo \"\$*\" >> '${TEST_ROOT}/sudo.log'"
}

_install() {
    INSTALL_STATUS=0
    INSTALL_OUTPUT=$(HOME="${TEST_ROOT}/home" PREFIX="${TEST_ROOT}/prefix" \
        bash "${TEST_ROOT}/clone/install.sh" "${@:2}" < <(printf '%b' "${1:-}") 2>&1) || INSTALL_STATUS=$?
}

test_installer_options_install_nothing() {
    local option
    setup_test_root
    _copy_project
    for option in -h --help; do
        CURRENT_TEST="test_installer_options_install_nothing (${option})"
        _install "" "$option"
        assert_equals "installer exit code" "0" "$INSTALL_STATUS"
        assert_contains "output" "./install.sh [options]" "$INSTALL_OUTPUT"
        assert_missing "${TEST_ROOT}/prefix"
    done

    CURRENT_TEST="test_installer_options_install_nothing (unknown option)"
    _install "" --hlep
    assert_equals "installer exit code" "1" "$INSTALL_STATUS"
    assert_contains "output" "unknown option: --hlep" "$INSTALL_OUTPUT"
    assert_missing "${TEST_ROOT}/prefix"
}

test_installed_command_runs_without_the_clone() {
    CURRENT_TEST="test_installed_command_runs_without_the_clone"
    local installed
    setup_test_root
    installed="${TEST_ROOT}/prefix/bin/cisaudit"
    _copy_project
    _install
    assert_equals "installer exit code" "0" "$INSTALL_STATUS"

    rm -r "${TEST_ROOT}/clone"
    assert_equals "version" "cisaudit v${VERSION}" "$(cd / && "$installed" --version 2>&1)"
    assert_contains "fixture audit" '"id": "6.2.1"' \
        "$("$installed" -q -c 6 -t "${PROJECT_DIR}/testdata/fixtures" -f json 2>&1)"
}

test_installing_again_leaves_no_old_files() {
    CURRENT_TEST="test_installing_again_leaves_no_old_files"
    setup_test_root
    _copy_project
    _install
    touch "${TEST_ROOT}/prefix/lib/cisaudit/checks/99_retired.sh"
    _install
    assert_equals "installer exit code" "0" "$INSTALL_STATUS"
    assert_missing "${TEST_ROOT}/prefix/lib/cisaudit/checks/99_retired.sh"
}

test_installer_stops_on_a_bash_that_is_too_old() {
    CURRENT_TEST="test_installer_stops_on_a_bash_that_is_too_old"
    setup_test_root
    _copy_project
    sed 's/^MIN_BASH_VERSION=.*/MIN_BASH_VERSION="99.0"/' \
        "${PROJECT_DIR}/install.sh" > "${TEST_ROOT}/clone/install.sh"
    _install
    assert_equals "installer exit code" "1" "$INSTALL_STATUS"
    assert_contains "message" "Bash 99.0 or newer required" "$INSTALL_OUTPUT"
    assert_missing "${TEST_ROOT}/prefix"
}

test_installer_fails_when_the_command_cannot_start() {
    CURRENT_TEST="test_installer_fails_when_the_command_cannot_start"
    setup_test_root
    _copy_project
    rm "${TEST_ROOT}/clone/src/lib/constants.sh"
    _install
    assert_equals "installer exit code" "1" "$INSTALL_STATUS"
    assert_contains "message" "constants.sh: No such file or directory" "$INSTALL_OUTPUT"
}

test_installer_finishes_without_a_terminal() {
    local tool stdin
    setup_test_root
    _copy_project
    stub_command apt-get "exit 0"
    rm "${TEST_ROOT}/stub-bin/shellcheck"
    for tool in awk bash cat chmod cp date dirname env grep ln mkdir readlink rm sed stat uname; do
        ln -s "$(PATH="$ORIGINAL_PATH" command -v "$tool")" "${TEST_ROOT}/stub-bin/${tool}"
    done

    for stdin in "" "y\n"; do
        CURRENT_TEST="test_installer_finishes_without_a_terminal (stdin '${stdin}')"
        PATH="${TEST_ROOT}/stub-bin" _install "$stdin"
        assert_equals "installer exit code" "0" "$INSTALL_STATUS"
        assert_contains "output" "shellcheck not found" "$INSTALL_OUTPUT"
        assert_contains "output" "Installation complete!" "$INSTALL_OUTPUT"
        assert_missing "${TEST_ROOT}/sudo.log"
    done
}

test_installer_uses_sudo_only_for_a_read_only_prefix() {
    CURRENT_TEST="test_installer_uses_sudo_only_for_a_read_only_prefix"
    (( EUID != 0 )) || return 0
    setup_test_root
    _copy_project
    _install
    assert_missing "${TEST_ROOT}/sudo.log"

    chmod 555 "${TEST_ROOT}/prefix/bin" "${TEST_ROOT}/prefix/lib"
    _install
    chmod 755 "${TEST_ROOT}/prefix/bin" "${TEST_ROOT}/prefix/lib"
    assert_contains "sudo calls" "ln -sfn" "$(cat "${TEST_ROOT}/sudo.log" 2>&1)"
}
