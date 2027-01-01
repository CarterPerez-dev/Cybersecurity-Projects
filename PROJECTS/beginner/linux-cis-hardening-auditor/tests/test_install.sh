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
# only when PREFIX is not writable, and doas only where there is no
# sudo, that the commands it prints work in a new terminal and name a
# cisaudit that sudo finds, that a missing tool comes from the package
# manager, that a run without a terminal neither stops at the offer to
# install shellcheck nor takes its stdin for an answer, and that the
# installer fails when Bash is too old or the installed command cannot
# start. sudo, doas, and the package managers are always stand-ins that
# run nothing as root, so no test can gain privileges.
#
# Connects to:
#   install.sh            - installer under test
#   tests/test_helpers.sh - setup_test_root, stub_command,
#                            assert_equals, assert_contains,
#                            assert_missing

_copy_project() {
    mkdir -p "${TEST_ROOT}/clone"
    cp -R "${PROJECT_DIR}/install.sh" "${PROJECT_DIR}/src" "${TEST_ROOT}/clone"
    echo "readonly HOME" > "${TEST_ROOT}/keep-home"
    stub_command shellcheck "exit 0"
    _stub_root_command sudo
}

_stub_root_command() {
    stub_command "$1" "echo \"\$*\" >> '${TEST_ROOT}/${1}.log'
umask > '${TEST_ROOT}/${1}.umask'
[ \"\$1\" != sh ] || echo '${TEST_ROOT}/prefix/bin/cisaudit'"
}

_become_root() {
    sed 's/EUID/0/g' "${PROJECT_DIR}/install.sh" > "${TEST_ROOT}/clone/install.sh"
}

_link_tools() {
    local tool
    for tool in awk bash cat chmod cp date dirname env find grep ln mkdir python3 readlink rm sed stat uname; do
        ln -s "$(PATH="$ORIGINAL_PATH" command -v "$tool")" "${TEST_ROOT}/stub-bin/${tool}"
    done
}

_install() {
    INSTALL_STATUS=0
    INSTALL_OUTPUT=$(BASH_ENV="${TEST_ROOT}/keep-home" HOME="${TEST_ROOT}/home" PREFIX="${TEST_ROOT}/prefix" \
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

test_prefix_may_be_relative_or_start_in_the_home() {
    local prefix folder
    setup_test_root
    _copy_project
    while IFS='|' read -r prefix folder; do
        CURRENT_TEST="test_prefix_may_be_relative_or_start_in_the_home (${prefix})"
        (cd "$TEST_ROOT" && BASH_ENV="${TEST_ROOT}/keep-home" HOME="${TEST_ROOT}/home" PREFIX="$prefix" \
            bash clone/install.sh) > /dev/null 2>&1 < /dev/null || true
        assert_equals "version" "cisaudit v${VERSION}" "$("${TEST_ROOT}/${folder}/bin/cisaudit" --version 2>&1)"
    done <<'CASES'
tools|tools
~/tools|home/tools
~|home
CASES
}

test_a_prefix_starts_in_the_home_where_nothing_names_it() {
    local before home
    home=$(unset HOME; echo ~)
    setup_test_root
    _copy_project
    for before in "unset HOME" "export HOME="; do
        CURRENT_TEST="test_a_prefix_starts_in_the_home_where_nothing_names_it (${before})"
        assert_contains "usage" "Copies the tool to ${home}/tools/lib/cisaudit" \
            "$($before; PREFIX=\~/tools bash "${TEST_ROOT}/clone/install.sh" --help 2>&1)"
    done
}

test_installer_run_as_root_leaves_the_folders_of_others() {
    local variable caller message owner folder="/usr/of-somebody"
    (( EUID != 0 )) || return 0
    setup_test_root
    _copy_project
    _become_root
    owner=$(stat -c %U /usr)
    while IFS='|' read -r variable caller message; do
        CURRENT_TEST="test_installer_run_as_root_leaves_the_folders_of_others (${variable}=${caller})"
        assert_equals "output" "[FAIL] ${message}" "$(env SUDO_USER= DOAS_USER= "${variable}=${caller}" \
            PREFIX="$folder" bash "${TEST_ROOT}/clone/install.sh" 2>&1 < /dev/null | sed 's/\x1b\[[0-9;]*m//g')"
    done <<CASES
SUDO_USER|${owner}|run this as ${owner}, without sudo; it asks for the rights of root where it needs them
DOAS_USER|${owner}|run this as ${owner}, without doas; it asks for the rights of root where it needs them
SUDO_USER|newcomer|${folder} belongs to ${owner}; run this with sudo -u ${owner} or set PREFIX to another directory
CASES

    CURRENT_TEST="test_installer_run_as_root_leaves_the_folders_of_others (a link)"
    ln -s /usr "${TEST_ROOT}/link"
    assert_contains "output" "${TEST_ROOT}/link belongs to ${owner}; run this with sudo -u ${owner} or" \
        "$(SUDO_USER=newcomer PREFIX="${TEST_ROOT}/link" bash "${TEST_ROOT}/clone/install.sh" 2>&1 < /dev/null)"

    CURRENT_TEST="test_installer_run_as_root_leaves_the_folders_of_others (an owner without a name)"
    stub_command stat "echo UNKNOWN"
    assert_contains "output" "${folder} belongs to somebody without a name on this system; set PREFIX to another" \
        "$(SUDO_USER=newcomer PREFIX="$folder" bash "${TEST_ROOT}/clone/install.sh" 2>&1 < /dev/null)"
    rm "${TEST_ROOT}/stub-bin/stat"

    CURRENT_TEST="test_installer_run_as_root_leaves_the_folders_of_others (sudo -u)"
    cp "${PROJECT_DIR}/install.sh" "${TEST_ROOT}/clone"
    assert_contains "output" "${folder} is not writable, using sudo" "$(SUDO_USER=newcomer \
        PREFIX="$folder" bash "${TEST_ROOT}/clone/install.sh" 2>&1 < /dev/null)"
}

test_installer_finds_the_project_with_cdpath_set() {
    CURRENT_TEST="test_installer_finds_the_project_with_cdpath_set"
    setup_test_root
    _copy_project
    (cd "$TEST_ROOT" && CDPATH="." PREFIX="${TEST_ROOT}/prefix" bash clone/install.sh) \
        > /dev/null 2>&1 < /dev/null || true
    assert_equals "version" "cisaudit v${VERSION}" "$("${TEST_ROOT}/prefix/bin/cisaudit" --version 2>&1)"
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

test_installer_stops_when_the_old_copy_cannot_be_deleted() {
    CURRENT_TEST="test_installer_stops_when_the_old_copy_cannot_be_deleted"
    setup_test_root
    _copy_project
    _install
    stub_command rm "exit 1"
    _install
    assert_equals "installer exit code" "1" "$INSTALL_STATUS"
    assert_missing "${TEST_ROOT}/prefix/lib/cisaudit/src"
}

test_everybody_can_read_what_a_strict_clone_installs() {
    CURRENT_TEST="test_everybody_can_read_what_a_strict_clone_installs"
    local installed
    setup_test_root
    installed="${TEST_ROOT}/prefix/lib/cisaudit"
    _copy_project
    find "${TEST_ROOT}/clone/src" -type d -exec chmod 700 {} +
    find "${TEST_ROOT}/clone/src" -type f -exec chmod 600 {} +
    _install
    assert_equals "installer exit code" "0" "$INSTALL_STATUS"
    assert_equals "modes" "755 755 644" \
        "$(stat -c '%a' "$installed" "${installed}/cisaudit.sh" "${installed}/lib/constants.sh" | xargs)"
}

test_everybody_can_open_only_the_folders_that_root_makes() {
    CURRENT_TEST="test_everybody_can_open_only_the_folders_that_root_makes"
    setup_test_root
    _copy_project
    if (( EUID != 0 )); then
        (umask 077; _install)
        assert_equals "modes of one's own" "700 700 700" \
            "$(stat -c '%a' "${TEST_ROOT}/prefix" "${TEST_ROOT}/prefix/bin" "${TEST_ROOT}/prefix/lib" | xargs)"
        rm -r "${TEST_ROOT}/prefix"
    fi

    _become_root
    (umask 077; _install)
    assert_equals "modes of root's" "755 755 755" \
        "$(stat -c '%a' "${TEST_ROOT}/prefix" "${TEST_ROOT}/prefix/bin" "${TEST_ROOT}/prefix/lib" | xargs)"
}

test_installer_finishes_without_a_terminal() {
    local stdin
    setup_test_root
    _copy_project
    _link_tools
    stub_command apt-get "exit 0"
    rm "${TEST_ROOT}/stub-bin/shellcheck"

    for stdin in "" "y\n"; do
        CURRENT_TEST="test_installer_finishes_without_a_terminal (stdin '${stdin}')"
        PATH="${TEST_ROOT}/stub-bin" _install "$stdin"
        assert_equals "installer exit code" "0" "$INSTALL_STATUS"
        assert_contains "output" "shellcheck not found" "$INSTALL_OUTPUT"
        assert_contains "output" "Installation complete!" "$INSTALL_OUTPUT"
        assert_contains "a machine without just" "bash tests/test_runner.sh" "$INSTALL_OUTPUT"
        assert_missing "${TEST_ROOT}/sudo.log"
    done
}

test_installer_gets_a_missing_tool() {
    local tool package
    while IFS='|' read -r tool package; do
        CURRENT_TEST="test_installer_gets_a_missing_tool (${tool})"
        setup_test_root
        _copy_project
        _link_tools
        rm "${TEST_ROOT}/stub-bin/${tool}"

        PATH="${TEST_ROOT}/stub-bin" _install
        assert_equals "exit code without a package manager" "1" "$INSTALL_STATUS"
        assert_contains "message" "Missing required tools: ${tool}" "$INSTALL_OUTPUT"

        stub_command brew "[ \"\$*\" != 'install ${package}' ] || ln -s '$(PATH="$ORIGINAL_PATH" command -v "$tool")' '${TEST_ROOT}/stub-bin/${tool}'"
        PATH="${TEST_ROOT}/stub-bin" _install
        assert_equals "installer exit code" "0" "$INSTALL_STATUS"
    done <<'CASES'
awk|gawk
find|findutils
CASES
}

test_installer_asks_the_package_manager_that_is_there() {
    local manager tool call
    (( EUID != 0 )) || return 0
    while IFS='|' read -r manager tool call; do
        CURRENT_TEST="test_installer_asks_the_package_manager_that_is_there (${manager})"
        setup_test_root
        _copy_project
        _link_tools
        rm "${TEST_ROOT}/stub-bin/${tool}"
        stub_command "$manager" "exit 1"
        PATH="${TEST_ROOT}/stub-bin" _install
        assert_contains "sudo calls" "$call" "$(cat "${TEST_ROOT}/sudo.log" 2>&1)"
    done <<'CASES'
apt-get|stat|apt-get install -y coreutils
dnf|sed|dnf install -y sed
pacman|grep|pacman -S --needed --noconfirm grep
zypper|find|zypper --non-interactive install findutils
apk|awk|apk add gawk
CASES
}

test_installer_goes_on_when_apt_cannot_read_its_lists() {
    CURRENT_TEST="test_installer_goes_on_when_apt_cannot_read_its_lists"
    setup_test_root
    _copy_project
    _become_root
    _link_tools
    rm "${TEST_ROOT}/stub-bin/find"
    stub_command apt-get "[ \"\$1\" != update ] || exit 100
ln -s '$(PATH="$ORIGINAL_PATH" command -v find)' '${TEST_ROOT}/stub-bin/find'"
    PATH="${TEST_ROOT}/stub-bin" _install
    assert_equals "installer exit code" "0" "$INSTALL_STATUS"
    assert_contains "output" "apt-get update had errors, going on" "$INSTALL_OUTPUT"
}

test_installer_names_the_command_as_the_terminal_finds_it() {
    CURRENT_TEST="test_installer_names_the_command_as_the_terminal_finds_it"
    local bin tools
    setup_test_root
    bin="${TEST_ROOT}/prefix/bin"
    tools="${TEST_ROOT}/stub-bin"
    _copy_project
    _link_tools
    PATH="$tools" _install
    assert_contains "not on the path" "${bin} is not in your PATH" "$INSTALL_OUTPUT"
    assert_contains "not on the path" "  ${bin}/cisaudit --list-controls" "$INSTALL_OUTPUT"

    PATH="${tools}:${bin}" _install
    assert_equals "complaints" "" "$(grep "in your PATH\|shellcheck not found" <<< "$INSTALL_OUTPUT")"
    assert_contains "on the path" "  cisaudit --list-controls" "$INSTALL_OUTPUT"

    stub_command cisaudit "exit 0"
    PATH="${tools}:${bin}" _install
    assert_contains "behind another" "stub-bin/cisaudit comes first in your PATH" "$INSTALL_OUTPUT"
    assert_contains "behind another" "  ${bin}/cisaudit --list-controls" "$INSTALL_OUTPUT"
}

test_installer_prints_a_command_that_sudo_finds() {
    CURRENT_TEST="test_installer_prints_a_command_that_sudo_finds"
    local audit
    (( EUID != 0 )) || return 0
    setup_test_root
    audit="  sudo ${TEST_ROOT}/prefix/bin/cisaudit"
    _copy_project
    _install
    assert_contains "in a home directory" "${audit}
${audit} -l 1 -f json -o report.json
${audit} -f html -o report.html
" "$INSTALL_OUTPUT"

    chmod 555 "${TEST_ROOT}/prefix/bin" "${TEST_ROOT}/prefix/lib"
    _install
    assert_contains "where sudo searches" "  sudo cisaudit -l 1" "$INSTALL_OUTPUT"

    stub_command sudo "[ \"\$1\" != sh ]"
    _install
    assert_contains "where it does not" "  sudo ${TEST_ROOT}/prefix/bin/cisaudit -l 1" "$INSTALL_OUTPUT"

    stub_command sudo "echo '${PROJECT_DIR}/src/cisaudit.sh'"
    _install
    chmod 755 "${TEST_ROOT}/prefix/bin" "${TEST_ROOT}/prefix/lib"
    assert_contains "where it finds another copy" "  sudo ${TEST_ROOT}/prefix/bin/cisaudit -l 1" "$INSTALL_OUTPUT"
}

test_installer_run_as_root_prints_commands_for_whoever_called_it() {
    CURRENT_TEST="test_installer_run_as_root_prints_commands_for_whoever_called_it"
    setup_test_root
    _copy_project
    _become_root
    SUDO_USER="newcomer" _install
    assert_contains "through sudo" "  sudo ${TEST_ROOT}/prefix/bin/cisaudit -l 1" "$INSTALL_OUTPUT"
    SUDO_USER="" DOAS_USER="newcomer" _install
    assert_contains "through doas" "  doas ${TEST_ROOT}/prefix/bin/cisaudit -l 1" "$INSTALL_OUTPUT"
    SUDO_USER="" DOAS_USER="" _install
    assert_contains "in a root shell" "  ${TEST_ROOT}/prefix/bin/cisaudit -l 1" "$INSTALL_OUTPUT"
}

test_printed_commands_work_in_a_new_terminal() {
    CURRENT_TEST="test_printed_commands_work_in_a_new_terminal"
    local output command commands
    setup_test_root
    _copy_project
    cp -R "${PROJECT_DIR}/testdata" "${TEST_ROOT}/clone"
    mv "${TEST_ROOT}/clone" "${TEST_ROOT}/my clone"
    output=$(PREFIX="${TEST_ROOT}/my tools" bash "${TEST_ROOT}/my clone/install.sh" 2>&1 < /dev/null) || true

    mapfile -t commands < <(sed -nE 's/^  (cd .*) && .*/\1/p; / (-t|--list-controls)/p' <<< "$output")
    assert_equals "number of commands" "3" "${#commands[@]}"
    for command in "${commands[@]}"; do
        CURRENT_TEST="test_printed_commands_work_in_a_new_terminal (${command})"
        assert_equals "exit code" "0" "$(cd / && bash -c "$command" > /dev/null 2>&1; echo $?)"
    done
}

test_installer_names_just_only_where_it_reads_the_justfile() {
    local script command
    setup_test_root
    _copy_project
    while IFS='|' read -r script command; do
        CURRENT_TEST="test_installer_names_just_only_where_it_reads_the_justfile (${script})"
        stub_command just "$script"
        _install
        assert_contains "printed command" "&& ${command}" "$INSTALL_OUTPUT"
    done <<CASES
exit 0|just test
exit 1|bash tests/test_runner.sh
[ "\$PWD" != '${TEST_ROOT}/clone' ]|bash tests/test_runner.sh
CASES
}

test_installer_uses_sudo_only_for_a_read_only_prefix() {
    CURRENT_TEST="test_installer_uses_sudo_only_for_a_read_only_prefix"
    (( EUID != 0 )) || return 0
    setup_test_root
    _copy_project
    _install
    assert_missing "${TEST_ROOT}/sudo.log"

    chmod 555 "${TEST_ROOT}/prefix/bin" "${TEST_ROOT}/prefix/lib"
    (umask 077; _install)
    chmod 755 "${TEST_ROOT}/prefix/bin" "${TEST_ROOT}/prefix/lib"
    assert_contains "sudo calls" "mkdir -p ${TEST_ROOT}/prefix/bin ${TEST_ROOT}/prefix/lib" \
        "$(cat "${TEST_ROOT}/sudo.log" 2>&1)"
    assert_contains "sudo calls" "ln -sfn" "$(cat "${TEST_ROOT}/sudo.log" 2>&1)"
    assert_equals "umask of sudo" "0022" "$(cat "${TEST_ROOT}/sudo.umask" 2>&1)"
}

test_installer_uses_doas_where_there_is_no_sudo() {
    CURRENT_TEST="test_installer_uses_doas_where_there_is_no_sudo"
    (( EUID != 0 )) || return 0
    setup_test_root
    _copy_project
    _link_tools
    rm "${TEST_ROOT}/stub-bin/sudo"
    PATH="${TEST_ROOT}/stub-bin" _install
    assert_contains "without either" "Run the first three commands in a root shell" "$INSTALL_OUTPUT"
    assert_contains "without either" "  ${TEST_ROOT}/prefix/bin/cisaudit -l 1" "$INSTALL_OUTPUT"

    chmod 555 "${TEST_ROOT}/prefix/bin" "${TEST_ROOT}/prefix/lib"
    PATH="${TEST_ROOT}/stub-bin" _install
    assert_equals "exit code without either" "1" "$INSTALL_STATUS"
    assert_contains "without either" "${TEST_ROOT}/prefix is not writable: run as root" "$INSTALL_OUTPUT"

    _stub_root_command doas
    PATH="${TEST_ROOT}/stub-bin" _install
    chmod 755 "${TEST_ROOT}/prefix/bin" "${TEST_ROOT}/prefix/lib"
    assert_contains "doas calls" "ln -sfn" "$(cat "${TEST_ROOT}/doas.log" 2>&1)"
    assert_contains "with doas" "  doas cisaudit -l 1" "$INSTALL_OUTPUT"
}
