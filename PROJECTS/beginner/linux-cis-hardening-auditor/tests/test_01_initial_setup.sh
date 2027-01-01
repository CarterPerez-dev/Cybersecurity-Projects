#!/usr/bin/env bash
# ©AngelaMos | 2026
# test_01_initial_setup.sh
#
# Tests for Section 1 (Initial Setup) checks
#
# Uses pass and fail fixture directories to verify kernel module
# detection (1.1.1-1.1.8), /tmp separate partition (1.2.1), /tmp mount
# options noexec/nosuid/nodev (1.2.2-1.2.4), ASLR enabled status
# (1.5.1), and core dump restrictions (1.5.2). Each test calls the
# corresponding check function against a fixture SYSROOT and asserts
# the expected status, most of them also key evidence substrings. Edited
# copies of the passing fixture cover loaded modules, commented and
# lookalike modprobe and fstab lines, a mount table that disagrees with
# fstab, package repositories and their keys (1.3.1, 1.3.2), GRUB
# passwords (1.4.1), rescue unit overrides (1.4.3), and prelink (1.5.3).
#
# Connects to:
#   checks/01_initial_setup.sh - check functions under test
#   tests/test_helpers.sh      - setup_test, setup_test_root,
#                                 write_root_file, stub_command,
#                                 assert_status, assert_evidence_contains,
#                                 assert_control, assert_both_fixtures

test_1_1_1_pass() {
    CURRENT_TEST="test_1_1_1_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_1_1_1
    assert_status "1.1.1" "PASS"
    assert_evidence_contains "1.1.1" "cramfs"
}

test_1_1_1_fail() {
    CURRENT_TEST="test_1_1_1_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_1_1_1
    assert_status "1.1.1" "FAIL"
    assert_evidence_contains "1.1.1" "cramfs"
}

test_1_2_1_pass() {
    CURRENT_TEST="test_1_2_1_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_1_2_1
    assert_status "1.2.1" "PASS"
    assert_evidence_contains "1.2.1" "/tmp"
}

test_1_2_1_fail() {
    CURRENT_TEST="test_1_2_1_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_1_2_1
    assert_status "1.2.1" "FAIL"
    assert_evidence_contains "1.2.1" "/tmp"
}

test_1_2_2_pass() {
    CURRENT_TEST="test_1_2_2_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_1_2_2
    assert_status "1.2.2" "PASS"
    assert_evidence_contains "1.2.2" "noexec"
}

test_1_2_2_fail() {
    CURRENT_TEST="test_1_2_2_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_1_2_2
    assert_status "1.2.2" "SKIP"
    assert_evidence_contains "1.2.2" "/tmp"
}

test_1_2_3_pass() {
    CURRENT_TEST="test_1_2_3_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_1_2_3
    assert_status "1.2.3" "PASS"
    assert_evidence_contains "1.2.3" "nosuid"
}

test_1_2_4_pass() {
    CURRENT_TEST="test_1_2_4_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_1_2_4
    assert_status "1.2.4" "PASS"
    assert_evidence_contains "1.2.4" "nodev"
}

test_1_5_1_pass() {
    CURRENT_TEST="test_1_5_1_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_1_5_1
    assert_status "1.5.1" "PASS"
    assert_evidence_contains "1.5.1" "ASLR is fully enabled"
}

test_1_5_1_fail() {
    CURRENT_TEST="test_1_5_1_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_1_5_1
    assert_status "1.5.1" "FAIL"
    assert_evidence_contains "1.5.1" "ASLR is disabled"
}

test_1_5_2_pass() {
    CURRENT_TEST="test_1_5_2_pass"
    setup_test "${PROJECT_DIR}/testdata/fixtures"
    check_1_5_2
    assert_status "1.5.2" "PASS"
    assert_evidence_contains "1.5.2" "Core dumps restricted"
}

test_1_5_2_fail() {
    CURRENT_TEST="test_1_5_2_fail"
    setup_test "${PROJECT_DIR}/testdata/fixtures_fail"
    check_1_5_2
    assert_status "1.5.2" "FAIL"
}

test_every_filesystem_module_has_its_own_control() {
    assert_both_fixtures "test_every_filesystem_module_has_its_own_control" <<'CASES'
1.1.1|/etc/modprobe.d/cramfs.conf|disabling cramfs
1.1.2|/etc/modprobe.d/freevxfs.conf|disabling freevxfs
1.1.3|/etc/modprobe.d/jffs2.conf|disabling jffs2
1.1.4|/etc/modprobe.d/hfs.conf|disabling hfs
1.1.5|/etc/modprobe.d/hfsplus.conf|disabling hfsplus
1.1.6|/etc/modprobe.d/squashfs.conf|disabling squashfs
1.1.7|/etc/modprobe.d/udf.conf|disabling udf
1.1.8|/etc/modprobe.d/vfat.conf|disabling vfat
CASES
}

test_tmp_options_are_checked_one_by_one() {
    local id missing options
    setup_test_root

    while IFS='|' read -r id missing options; do
        CURRENT_TEST="test_tmp_options_are_checked_one_by_one (${missing})"
        write_root_file "/etc/fstab" "tmpfs /tmp tmpfs ${options} 0 0"
        assert_control "$id" "FAIL" "${missing} is not set on /tmp"
        write_root_file "/etc/fstab" "tmpfs /tmp tmpfs ${options},${missing} 0 0"
        assert_control "$id" "PASS" "${missing} is set on /tmp"
    done <<'CASES'
1.2.2|noexec|defaults,nosuid,nodev
1.2.3|nosuid|defaults,noexec,nodev
1.2.4|nodev|defaults,noexec,nosuid
CASES
}

test_package_repositories_need_an_active_entry() {
    local expected path content
    setup_test_root

    while IFS='|' read -r expected path content; do
        CURRENT_TEST="test_package_repositories_need_an_active_entry (${path}: ${content})"
        rm -rf "${TEST_ROOT}/etc/apt"
        write_root_file "$path" "$content"
        assert_control "1.3.1" "$expected"
    done <<'CASES'
PASS|/etc/apt/sources.list|deb http://deb.debian.org/debian bookworm main
PASS|/etc/apt/sources.list|# mirror\n  deb [arch=amd64] http://deb.debian.org/debian bookworm main
PASS|/etc/apt/sources.list.d/backports.list|deb http://deb.debian.org/debian bookworm-backports main
PASS|/etc/apt/sources.list.d/debian.sources|Types: deb\nURIs: http://deb.debian.org/debian\nSuites: bookworm\nComponents: main
FAIL|/etc/apt/sources.list|#deb http://deb.debian.org/debian bookworm main
FAIL|/etc/apt/sources.list|deb-src http://deb.debian.org/debian bookworm main
FAIL|/etc/apt/sources.list.d/backports.list|# deb http://deb.debian.org/debian bookworm-backports main
FAIL|/etc/apt/sources.list.d/backports.list.save|deb http://deb.debian.org/debian bookworm-backports main
CASES

    CURRENT_TEST="test_package_repositories_need_an_active_entry (evidence)"
    write_root_file "/etc/apt/sources.list" "deb http://deb.debian.org/debian bookworm main\ndeb http://deb.debian.org/debian bookworm-updates main"
    write_root_file "/etc/apt/sources.list.d/debian.sources" "Types: deb\nURIs: http://deb.debian.org/debian-security"
    assert_control "1.3.1" "PASS" "Found 2 repo(s) in sources.list; 1 source file(s) in sources.list.d"
}

test_repository_keys_are_found_in_both_directories() {
    local expected path
    setup_test_root

    while IFS='|' read -r expected path; do
        CURRENT_TEST="test_repository_keys_are_found_in_both_directories (${path})"
        rm -rf "${TEST_ROOT}/etc/apt"
        write_root_file "$path" "key"
        assert_control "1.3.2" "$expected"
    done <<'CASES'
PASS|/etc/apt/trusted.gpg.d/debian-archive-bookworm-stable.asc
PASS|/etc/apt/trusted.gpg.d/vendor.gpg
PASS|/etc/apt/keyrings/vendor.asc
PASS|/etc/apt/keyrings/vendor.gpg
FAIL|/etc/apt/keyrings/README
CASES
}

test_prelink_counts_as_a_package_or_a_program() {
    CURRENT_TEST="test_prelink_counts_as_a_package_or_a_program"
    setup_test_root
    assert_control "1.5.3" "PASS"
    write_root_file "/usr/sbin/prelink" ""
    assert_control "1.5.3" "FAIL" "/usr/sbin/prelink"

    SYSROOT="/"
    stub_command dpkg-query "echo 'install ok installed'"
    assert_control "1.5.3" "FAIL" "prelink is installed"

    stub_command dpkg-query "echo 'deinstall ok config-files'"
    assert_control "1.5.3" "PASS" "prelink is not installed"
}

test_core_dump_limit_must_be_exactly_zero() {
    local expected line
    setup_test_root

    while IFS='|' read -r expected line; do
        CURRENT_TEST="test_core_dump_limit_must_be_exactly_zero (${line})"
        write_root_file "/etc/security/limits.conf" ""
        write_root_file "/etc/security/limits.d/core.conf" "$line"
        assert_control "1.5.2" "$expected"

        write_root_file "/etc/security/limits.d/core.conf" ""
        write_root_file "/etc/security/limits.conf" "$line"
        assert_control "1.5.2" "$expected"
    done <<'CASES'
PASS|* hard core 0
PASS|*\thard\tcore\t0 # no dumps
FAIL|* hard core 0999
FAIL|#* hard core 0
CASES
}

test_loaded_filesystem_module_fails_despite_modprobe_config() {
    CURRENT_TEST="test_loaded_filesystem_module_fails_despite_modprobe_config"
    setup_test_root
    write_root_file "/proc/modules" "vfat 24576 1 - Live 0x0000000000000000\nfat 102400 1 vfat, Live 0x0000000000000000"
    assert_control "1.1.8" "FAIL" "vfat module is currently loaded"
    assert_control "1.1.1" "PASS"
}

test_modprobe_directives_match_as_whole_lines() {
    local id expected line
    setup_test_root
    rm "${TEST_ROOT}"/etc/modprobe.d/*.conf

    while IFS='|' read -r id expected line; do
        CURRENT_TEST="test_modprobe_directives_match_as_whole_lines (${line})"
        write_root_file "/etc/modprobe.d/local.conf" "$line"
        assert_control "$id" "$expected"
    done <<'CASES'
1.1.1|FAIL|# install cramfs /bin/true
1.1.1|FAIL|#blacklist cramfs
1.1.1|FAIL|install cramfs /bin/truecrypt
1.1.1|FAIL|install cramfs /bin/true && /sbin/insmod cramfs.ko
1.1.4|FAIL|blacklist hfsplus
1.1.5|PASS|blacklist hfsplus
1.1.1|PASS|blacklist cramfs # read-only images are not used here
1.1.1|PASS|  install\tcramfs   /bin/false
1.1.1|PASS|install cramfs /usr/bin/true
CASES
}

test_tmp_controls_follow_the_mount_table() {
    CURRENT_TEST="test_tmp_controls_follow_the_mount_table"
    setup_test_root
    write_root_file "/etc/fstab" "/dev/sda1 / ext4 defaults 0 1"
    write_root_file "/proc/mounts" "/dev/sda1 / ext4 rw,relatime 0 0\ntmpfs /tmp tmpfs rw,nosuid,nodev,size=8g 0 0"
    assert_control "1.2.1" "PASS"
    assert_control "1.2.2" "FAIL" "noexec is not set"
    assert_control "1.2.3" "PASS"
    assert_control "1.2.4" "PASS"

    write_root_file "/etc/fstab" "tmpfs /tmp tmpfs defaults,noexec,nosuid,nodev 0 0"
    write_root_file "/proc/mounts" "/dev/sda1 / ext4 rw,relatime 0 0"
    assert_control "1.2.1" "FAIL" "not mounted"
    assert_control "1.2.2" "SKIP"
}

test_tmp_fstab_entry_matches_by_field() {
    CURRENT_TEST="test_tmp_fstab_entry_matches_by_field"
    setup_test_root
    write_root_file "/etc/fstab" "#tmpfs /tmp tmpfs noexec,nosuid,nodev 0 0"
    assert_control "1.2.1" "FAIL"
    assert_control "1.2.2" "SKIP"

    write_root_file "/etc/fstab" "/tmp /srv/scratch none bind 0 0\n/srv/data /mnt/data none bind,x-note=see /tmp 0"
    assert_control "1.2.1" "FAIL"

    write_root_file "/etc/fstab" "tmpfs /tmp tmpfs defaults,nosuid,nodev,x-note=noexec-later 0 0"
    assert_control "1.2.1" "PASS"
    assert_control "1.2.2" "FAIL" "noexec is not set"
    assert_control "1.2.3" "PASS"
}

test_grub_password_needs_superusers_and_a_password() {
    local expected config
    local hash="grub.pbkdf2.sha512.10000.AAAA.BBBB"
    setup_test_root

    while IFS='|' read -r expected config; do
        CURRENT_TEST="test_grub_password_needs_superusers_and_a_password (${config})"
        write_root_file "/boot/grub/grub.cfg" "set timeout=5\n${config//HASH/$hash}"
        assert_control "1.4.1" "$expected"
    done <<'CASES'
PASS|set superusers="root"\npassword_pbkdf2 root HASH
PASS|\tset superusers=root\n\tpassword root secret
FAIL|password_pbkdf2 root HASH
FAIL|set superusers="root"
FAIL|#set superusers="root"\n#password_pbkdf2 root HASH
FAIL|set superusers="root"\npassword_pbkdf2 root
CASES
}

test_grub_password_must_reach_the_generated_config() {
    CURRENT_TEST="test_grub_password_must_reach_the_generated_config"
    local password='set superusers="root"\npassword_pbkdf2 root grub.pbkdf2.sha512.10000.AAAA.BBBB'
    setup_test_root
    write_root_file "/etc/grub.d/40_custom" "#!/bin/sh\nexec tail -n +3 \$0\n${password}"
    assert_control "1.4.1" "PASS" "/etc/grub.d"

    write_root_file "/boot/grub/grub.cfg" "set timeout=5"
    assert_control "1.4.1" "FAIL"
}

test_grub_password_ignores_settings_grub_never_reads() {
    CURRENT_TEST="test_grub_password_ignores_settings_grub_never_reads"
    setup_test_root
    write_root_file "/etc/default/grub" "GRUB_PASSWORD=secret\nGRUB_USERS=root"
    assert_control "1.4.1" "FAIL"

    write_root_file "/etc/grub.d/40_custom" "# choose a password before enabling the menu"
    assert_control "1.4.1" "FAIL"
}

test_grub_password_is_skipped_when_grub_cfg_is_unreadable() {
    CURRENT_TEST="test_grub_password_is_skipped_when_grub_cfg_is_unreadable"
    (( EUID != 0 )) || return 0
    setup_test_root
    write_root_file "/boot/grub/grub.cfg" "set timeout=5"
    chmod 000 "${TEST_ROOT}/boot/grub/grub.cfg"
    assert_control "1.4.1" "SKIP" "not readable"
}

_write_rescue_units() {
    local mode
    for mode in rescue emergency; do
        write_root_file "/usr/lib/systemd/system/${mode}.service" \
            "[Unit]\nDocumentation=man:sulogin(8)\n[Service]\nExecStart=-/lib/systemd/systemd-sulogin-shell ${mode}"
    done
}

test_rescue_modes_pass_with_vendor_units() {
    CURRENT_TEST="test_rescue_modes_pass_with_vendor_units"
    setup_test_root
    _write_rescue_units
    assert_control "1.4.3" "PASS"

    write_root_file "/etc/systemd/system/rescue.service.d/tty.conf" \
        "[Service]\nExecStart=\nExecStart=-/bin/sh -c \"/usr/sbin/sulogin; systemctl default\""
    assert_control "1.4.3" "PASS"
}

test_rescue_modes_fail_when_an_override_starts_a_shell() {
    CURRENT_TEST="test_rescue_modes_fail_when_an_override_starts_a_shell"
    setup_test_root
    _write_rescue_units
    write_root_file "/etc/systemd/system/rescue.service.d/override.conf" \
        "[Service]\nExecStart=\nExecStart=-/bin/bash"
    assert_control "1.4.3" "FAIL" "rescue.service"

    setup_test_root
    _write_rescue_units
    write_root_file "/etc/systemd/system/emergency.service" \
        "[Unit]\nDocumentation=man:sulogin(8)\n[Service]\nExecStart=-/bin/sh"
    assert_control "1.4.3" "FAIL" "emergency.service"

    write_root_file "/etc/inittab" "~~:S:wait:/sbin/sulogin"
    assert_control "1.4.3" "FAIL" "emergency.service"
}

test_rescue_drop_ins_apply_in_file_name_order() {
    CURRENT_TEST="test_rescue_drop_ins_apply_in_file_name_order"
    local shell="[Service]\nExecStart=\nExecStart=-/bin/bash"
    local login="[Service]\nExecStart=\nExecStart=-/usr/sbin/sulogin"
    setup_test_root
    _write_rescue_units
    write_root_file "/etc/systemd/system/rescue.service.d/10-local.conf" "$shell"
    write_root_file "/run/systemd/system/rescue.service.d/20-runtime.conf" "$login"
    assert_control "1.4.3" "PASS"

    write_root_file "/etc/systemd/system/rescue.service.d/10-local.conf" "$login"
    write_root_file "/run/systemd/system/rescue.service.d/20-runtime.conf" "$shell"
    assert_control "1.4.3" "FAIL" "rescue.service"

    local name previous=""
    setup_test_root
    _write_rescue_units
    for name in 10-a 20-b 30-c 40-d 50-e 60-f; do
        CURRENT_TEST="test_rescue_drop_ins_apply_in_file_name_order (${name} last)"
        [[ -z "$previous" ]] || write_root_file "$previous" "$login"
        previous="/etc/systemd/system/rescue.service.d/${name}.conf"
        write_root_file "$previous" "$shell"
        assert_control "1.4.3" "FAIL" "rescue.service"
    done
}

test_inittab_counts_without_systemd_units() {
    CURRENT_TEST="test_inittab_counts_without_systemd_units"
    setup_test_root
    write_root_file "/etc/inittab" "# ~~:S:wait:/sbin/sulogin"
    assert_control "1.4.3" "FAIL"

    write_root_file "/etc/inittab" "~~:S:wait:/sbin/sulogin"
    assert_control "1.4.3" "PASS" "/etc/inittab"
}
