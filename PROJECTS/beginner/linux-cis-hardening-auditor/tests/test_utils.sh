#!/usr/bin/env bash
# ©AngelaMos | 2026
# test_utils.sh
#
# Tests for the shared utility functions
#
# Covers the system names that detect_os reads from os-release files,
# which may leave out a key or quote it in either style. Checks that the
# log functions and printable cannot pass an escape sequence on to the
# terminal, that printable keeps the letters of every language, that
# unreadable_path names the file or directory that stops the current
# user, and that service queries print nothing, because their output
# would end up in a report.
#
# Connects to:
#   lib/utils.sh          - functions under test
#   tests/test_helpers.sh - setup_test_root, write_root_file,
#                            stub_command, assert_equals, assert_contains

test_os_release_keys_may_be_missing_or_quoted() {
    local id version content
    setup_test_root

    while IFS='|' read -r id version content; do
        CURRENT_TEST="test_os_release_keys_may_be_missing_or_quoted (${content})"
        write_root_file "/etc/os-release" "$content"
        detect_os
        assert_equals "ID" "$id" "$DETECTED_ID"
        assert_equals "VERSION_ID" "$version" "$DETECTED_VERSION"
    done <<'CASES'
debian|12|ID=debian\nVERSION_ID="12"
debian|unknown|NAME="Debian GNU/Linux"\nVERSION_CODENAME=forky\nID=debian
ubuntu|24.04|ID='ubuntu'\nID_LIKE=debian\nVERSION_ID='24.04'
unknown|1|NAME="Custom"\nID_LIKE=debian\nVERSION_ID="1"
unknown|unknown|NAME="Custom"
CASES

    CURRENT_TEST="test_os_release_keys_may_be_missing_or_quoted (no file)"
    rm "${TEST_ROOT}/etc/os-release"
    detect_os
    assert_equals "ID" "unknown" "$DETECTED_ID"
    assert_equals "VERSION_ID" "unknown" "$DETECTED_VERSION"
}

test_log_messages_are_printed_literally() {
    local level
    local message='C:\temp\new \033]0;title\007'
    local QUIET="false"

    for level in info warn fail; do
        CURRENT_TEST="test_log_messages_are_printed_literally (${level})"
        assert_contains "message" "$message" "$("$level" "$message" 2>&1 || true)"
    done
}

test_printable_leaves_nothing_a_terminal_would_act_on() {
    CURRENT_TEST="test_printable_leaves_nothing_a_terminal_would_act_on"
    assert_equals "title sequence" "a?]0;title?b" "$(printable $'a\033]0;title\007b')"
    assert_equals "8-bit control" "a?31mb" "$(printable $'a\xc2\x9b31mb')"
    assert_equals "first and last 8-bit control" "a?b?c" "$(printable $'a\xc2\x80b\xc2\x9fc')"
    assert_equals "8-bit control that is not UTF-8" "a?31mb" "$(printable $'a\x9b31mb')"
    assert_equals "line break" "a??b" "$(printable $'a\r\nb')"
    assert_equals "plain text" 'PermitRootLogin = "yes" (expected \no)' \
        "$(printable 'PermitRootLogin = "yes" (expected \no)')"
}

test_printable_keeps_text_in_every_language() {
    local text

    # In UTF-8 the letter ě ends in the byte 0x9b, an 8-bit control.
    for text in "müller, möller" "ěščřž" "Ελλάδα" "日本語"; do
        CURRENT_TEST="test_printable_keeps_text_in_every_language (${text})"
        assert_equals "text" "$text" "$(printable "$text")"
    done

    CURRENT_TEST="test_printable_keeps_text_in_every_language (Latin-1)"
    assert_equals "text" "m?ller" "$(printable $'m\xfcller')"
}

test_unreadable_path_names_what_blocks_the_way() {
    local expected mode locked wanted
    (( EUID != 0 )) || return 0

    while IFS='|' read -r expected mode locked wanted; do
        CURRENT_TEST="test_unreadable_path_names_what_blocks_the_way (${wanted} with ${locked} at ${mode})"
        setup_test_root
        chmod "$mode" "${TEST_ROOT}${locked}"
        assert_equals "blocking path" "$expected" "$(unreadable_path "$wanted" || true)"
        chmod 755 "${TEST_ROOT}${locked}"
    done <<'CASES'
|644|/etc/shadow|/etc/shadow
|644|/etc/shadow|/etc/no-such-file
|644|/etc/shadow|/etc/no-such-directory/*.conf
/etc/shadow|000|/etc/shadow|/etc/shadow
/etc/audit|000|/etc/audit|/etc/audit/rules.d/*.rules
/etc/audit/rules.d|311|/etc/audit/rules.d|/etc/audit/rules.d/*.rules
/etc/audit/rules.d|444|/etc/audit/rules.d|/etc/audit/rules.d/*.rules
/etc/audit/rules.d/cis.rules|000|/etc/audit/rules.d/cis.rules|/etc/audit/rules.d/*.rules
CASES
}

test_service_queries_print_nothing() {
    CURRENT_TEST="test_service_queries_print_nothing"
    setup_test_root
    SYSROOT="/"
    # shellcheck disable=SC2016 # $2 belongs to the generated stub
    stub_command systemctl '[ "$2" = --quiet ] || echo enabled'
    assert_equals "is-enabled" "" "$(service_is_enabled rsyslog)"
    assert_equals "is-active" "" "$(service_is_active rsyslog)"
}
