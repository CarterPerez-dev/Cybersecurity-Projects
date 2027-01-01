"""
©AngelaMos | 2026
test_probes.py

Tests what each C probe reports for a system call

The probes run as functions of a shared library, with kernel_stub.h as their
kernel. EVENT_TYPES lists the traced syscalls by hand, so the event type of a
new probe is checked only after it is added there.

Tests:
  TestRingBuffer, TestSelfFilter, TestTimestamps - What all probes share
  TestSyscallCoverage - Event type of every syscall, flags and swapped files
  TestSocketAddresses, TestIdentityChanges, TestTruncation - Other arguments
  TestPaths - Relative names, mounts, long and unreadable names

Connects to:
  conftest.py - probes, which is a NativeProbes
  native_probes.py - STUB_OPEN_FD
  config.py, processor.py - sizes that the C code has to agree with
"""
from __future__ import annotations

import ctypes
import os
import platform
import socket
import struct
import time
from datetime import datetime, timedelta, timezone

import pytest

from src.config import DIR_NAME_LEN, RING_BUFFER_BYTES
from src.processor import RawEvent

from .native_probes import STUB_OPEN_FD


AT_FDCWD = -100
RENAME_NOREPLACE = 1
RENAME_EXCHANGE = 2
UNCHANGED = -1
EIGHT_HOURS_NS = 8 * 3600 * 1_000_000_000

X86_ONLY_SYSCALLS = ("creat", "fork", "open", "rename", "unlink", "vfork")

EVENT_TYPES = {
    "accept": "accept4",
    "accept4": "accept4",
    "bind": "bind",
    "clone": "clone",
    "clone3": "clone",
    "connect": "connect",
    "creat": "openat",
    "execve": "execve",
    "execveat": "execve",
    "finit_module": "init_module",
    "fork": "clone",
    "fsopen": "mount",
    "ftruncate": "truncate",
    "init_module": "init_module",
    "listen": "listen",
    "mount": "mount",
    "move_mount": "mount",
    "open": "openat",
    "openat": "openat",
    "openat2": "openat",
    "ptrace": "ptrace",
    "rename": "renameat2",
    "renameat": "renameat2",
    "renameat2": "renameat2",
    "setgid": "setgid",
    "setregid": "setgid",
    "setresgid": "setgid",
    "setresuid": "setuid",
    "setreuid": "setuid",
    "setuid": "setuid",
    "truncate": "truncate",
    "unlink": "unlinkat",
    "unlinkat": "unlinkat",
    "vfork": "clone",
}

CALLS_BY_PATH = {
    "creat": lambda path: (path, 0o644),
    "execve": lambda path: (path,),
    "execveat": lambda path: (AT_FDCWD, path),
    "open": lambda path: (path, 0),
    "openat": lambda path: (AT_FDCWD, path, 0),
    "openat2": lambda path: (AT_FDCWD, path, b""),
    "rename": lambda path: (b"old", path),
    "renameat": lambda path: (AT_FDCWD, b"old", AT_FDCWD, path),
    "renameat2": lambda path: (AT_FDCWD, b"old", AT_FDCWD, path, 0),
    "truncate": lambda path: (path, 0),
    "unlink": lambda path: (path,),
    "unlinkat": lambda path: (AT_FDCWD, path, 0),
}

CALLS_BY_DESCRIPTOR = {
    "execveat": lambda name: (STUB_OPEN_FD, name),
    "openat": lambda name: (STUB_OPEN_FD, name, 0),
    "openat2": lambda name: (STUB_OPEN_FD, name, b""),
    "renameat": lambda name: (AT_FDCWD, b"old", STUB_OPEN_FD, name),
    "renameat2": lambda name: (AT_FDCWD, b"old", STUB_OPEN_FD, name, 0),
    "unlinkat": lambda name: (STUB_OPEN_FD, name, 0),
}


def _fire(probes, syscall, *args):
    """
    Fire a probe that must submit exactly one event and return it
    """
    if syscall in X86_ONLY_SYSCALLS and platform.machine() != "x86_64":
        pytest.skip(f"{syscall} is not a system call on this architecture")

    events = probes.enter(syscall, *args)
    assert len(events) == 1
    return events[0]


def _sockaddr(family, port = 0, address = "0.0.0.0"):
    """
    Pack an address the way a process passes it to connect or bind
    """
    host = struct.pack("!H4s8x", port, socket.inet_aton(address))
    return struct.pack("=H", family) + host


class TestRingBuffer:
    """
    Tests for the ring buffer the probes share
    """
    def test_ring_has_the_configured_size(self, probes):
        """
        Asks BCC for RING_BUFFER_BYTES in a power of two pages
        """
        assert probes.ring_pages * os.sysconf("SC_PAGE_SIZE") == RING_BUFFER_BYTES
        assert probes.ring_pages.bit_count() == 1

    def test_record_has_the_size_the_parser_expects(self, probes):
        """
        Keeps struct event and RawEvent in step
        """
        probes.enter("setuid", 0)

        assert probes.record_bytes == ctypes.sizeof(RawEvent)


class TestSelfFilter:
    """
    Tests for keeping the tracer out of its own event stream
    """
    def _become_the_tracer(self, probes):
        """
        Make every following call come from this very process
        """
        namespace = os.stat("/proc/self/ns/pid")
        probes.context.pidns_dev = namespace.st_dev
        probes.context.pidns_ino = namespace.st_ino
        probes.context.tgid = os.getpid()

    def test_every_probe_records_other_processes(self, probes):
        """
        No hooked syscall is silent when another process makes it
        """
        assert [name for name in probes.syscalls if not probes.enter(name)] == []

    def test_no_probe_records_the_tracer(self, probes):
        """
        Every hooked syscall is silent when the tracer makes it
        """
        self._become_the_tracer(probes)

        assert [name for name in probes.syscalls if probes.enter(name)] == []

    def test_same_pid_in_another_namespace_is_recorded(self, probes):
        """
        A process elsewhere that shares the tracer's PID stays visible
        """
        self._become_the_tracer(probes)
        probes.context.pidns_ino += 1

        assert len(probes.enter("setuid", 0)) == 1


class TestTimestamps:
    """
    Tests for converting kernel time to wall clock time
    """
    def test_event_time_includes_time_spent_suspended(self, probes):
        """
        Stamps events correctly on a machine that has slept
        """
        since_boot = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        probes.context.boot_ns = since_boot
        probes.context.ktime_ns = since_boot - EIGHT_HOURS_NS

        event = _fire(probes, "setuid", 0)

        drift = abs(event.timestamp - datetime.now(tz = timezone.utc))
        assert drift < timedelta(seconds = 0.5)


class TestSocketAddresses:
    """
    Tests for reading the address passed to connect and bind
    """
    @pytest.mark.parametrize(
        "family",
        [socket.AF_UNIX,
         socket.AF_INET,
         socket.AF_INET6],
    )
    def test_address_family_is_recorded(self, probes, family):
        """
        Reports the family of every connection, not only IPv4
        """
        event = _fire(probes, "connect", STUB_OPEN_FD, _sockaddr(family))

        assert event.protocol == family

    @pytest.mark.parametrize("kind", [socket.SOCK_STREAM, socket.SOCK_DGRAM])
    @pytest.mark.parametrize("syscall", ["connect", "bind"])
    def test_socket_type_is_recorded(self, probes, syscall, kind):
        """
        Tells a TCP socket from a UDP socket by its descriptor
        """
        probes.context.socket_type = kind

        event = _fire(probes, syscall, STUB_OPEN_FD, _sockaddr(socket.AF_INET))

        assert event.socket_type == kind

    def test_wildcard_bind_keeps_its_port(self, probes):
        """
        Shows the port of a server listening on every interface
        """
        address = _sockaddr(socket.AF_INET, port = 4444)

        event = _fire(probes, "bind", STUB_OPEN_FD, address)

        assert (event.addr_v4, event.port) == ("0.0.0.0", 4444)


class TestSyscallCoverage:
    """
    Tests for the syscalls behind each event type
    """
    @pytest.mark.parametrize(("syscall", "event_type"), EVENT_TYPES.items())
    def test_syscall_reports_its_event_type(self, probes, syscall, event_type):
        """
        Reports calls that do the same thing as the same event
        """
        assert _fire(probes, syscall).event_type == event_type

    def test_open_reports_its_flags(self, probes):
        """
        Tells a read from a write for the oldest way to open a file
        """
        assert _fire(probes, "open", b"/tmp/x", os.O_RDWR).flags == os.O_RDWR

    def test_openat2_reports_its_flags(self, probes):
        """
        Reads the flags out of the structure openat2 takes
        """
        how = struct.pack("=QQQ", os.O_WRONLY, 0, 0)

        event = _fire(probes, "openat2", AT_FDCWD, b"/tmp/x", how)

        assert event.flags == os.O_WRONLY

    def test_creat_is_a_truncating_write(self, probes):
        """
        Reports the flags creat implies
        """
        event = _fire(probes, "creat", b"/tmp/x", 0o644)

        assert event.flags == os.O_CREAT | os.O_WRONLY | os.O_TRUNC

    @pytest.mark.parametrize(
        ("flags",
         "changed"),
        [
            (RENAME_NOREPLACE,
             {"/tmp/x"}),
            (RENAME_EXCHANGE,
             {"/tmp/x",
              "/etc/cron.d/job"}),
        ],
    )
    def test_rename_reports_every_name_that_changes_hands(
        self,
        probes,
        flags,
        changed,
    ):
        """
        Names the old path only if a swap puts the other file there
        """
        probes.context.open_fd = probes.directory("/etc/cron.d")

        events = probes.enter(
            "renameat2",
            STUB_OPEN_FD,
            b"job",
            AT_FDCWD,
            b"/tmp/x",
            flags,
        )

        assert {event.event_type for event in events} == {"renameat2"}
        assert {event.filename for event in events} == changed

    def test_mount_calls_name_what_they_mount(self, probes):
        """
        Shows the filesystem type and the place it is attached to
        """
        opened = _fire(probes, "fsopen", b"tmpfs", 0)
        attached = _fire(
            probes,
            "move_mount",
            STUB_OPEN_FD,
            b"",
            AT_FDCWD,
            b"/mnt",
            0,
        )

        assert (opened.filename, attached.filename) == ("tmpfs", "/mnt")


class TestIdentityChanges:
    """
    Tests for the syscalls that change user and group IDs
    """
    @pytest.mark.parametrize("syscall", ["setuid", "setreuid", "setresuid"])
    def test_real_user_change_is_reported(self, probes, syscall):
        """
        Reports the real user ID a process asks for
        """
        event = _fire(probes, syscall, 1234, UNCHANGED, UNCHANGED)

        assert event.target_uid == 1234

    @pytest.mark.parametrize("syscall", ["setgid", "setregid", "setresgid"])
    def test_real_group_change_is_reported(self, probes, syscall):
        """
        Reports the real group ID a process asks for
        """
        event = _fire(probes, syscall, 1234, UNCHANGED, UNCHANGED)

        assert event.target_gid == 1234

    @pytest.mark.parametrize(
        "syscall",
        ["setreuid",
         "setresuid",
         "setregid",
         "setresgid"],
    )
    def test_effective_only_change_is_not_recorded(self, probes, syscall):
        """
        Skips the switches setuid programs make while they work
        """
        assert probes.enter(syscall, UNCHANGED, 0, UNCHANGED) == []


class TestTruncation:
    """
    Tests for emptying a file without opening it with O_TRUNC
    """
    def test_truncate_to_zero_is_recorded(self, probes):
        """
        Names the file emptied by truncate
        """
        event = _fire(probes, "truncate", b"/var/log/syslog", 0)

        assert (event.event_type, event.filename) == ("truncate", "/var/log/syslog")

    def test_ftruncate_to_zero_names_the_open_file(self, probes):
        """
        Finds the path behind the file descriptor
        """
        probes.context.open_fd = probes.directory("/var/log/syslog")

        event = _fire(probes, "ftruncate", STUB_OPEN_FD, 0)

        assert (event.event_type, event.filename) == ("truncate", "/var/log/syslog")

    def test_resizing_a_file_is_not_recorded(self, probes):
        """
        Ignores calls that leave content in place
        """
        assert probes.enter("ftruncate", STUB_OPEN_FD, 4096) == []
        assert probes.enter("truncate", b"/var/lib/db", 4096) == []


class TestPaths:
    """
    Tests for turning the name a process gives into a full path
    """
    @pytest.mark.parametrize("syscall", CALLS_BY_PATH)
    def test_full_path_is_reported_as_given(self, probes, syscall):
        """
        Ignores the working directory when the path is absolute
        """
        probes.context.cwd = probes.directory("/var/log")

        event = _fire(probes, syscall, *CALLS_BY_PATH[syscall](b"/etc/shadow"))

        assert event.filename == "/etc/shadow"

    @pytest.mark.parametrize("syscall", CALLS_BY_PATH)
    def test_name_is_joined_to_the_working_directory(self, probes, syscall):
        """
        Finds a file named relative to where the process is
        """
        probes.context.cwd = probes.directory("/var/log")

        event = _fire(probes, syscall, *CALLS_BY_PATH[syscall](b"syslog"))

        assert event.filename == "/var/log/syslog"

    @pytest.mark.parametrize("syscall", CALLS_BY_DESCRIPTOR)
    def test_name_is_joined_to_an_open_directory(self, probes, syscall):
        """
        Finds a file named relative to a directory descriptor
        """
        probes.context.open_fd = probes.directory("/etc/cron.d")

        event = _fire(probes, syscall, *CALLS_BY_DESCRIPTOR[syscall](b"job"))

        assert event.filename == "/etc/cron.d/job"

    def test_name_may_climb_out_of_its_directory(self, probes):
        """
        Follows parent references to the file they lead to
        """
        probes.context.cwd = probes.directory("/home/user")

        event = _fire(probes, "openat", AT_FDCWD, b"../../etc/shadow", 0)

        assert event.filename == "/etc/shadow"

    def test_program_started_by_descriptor_is_named(self, probes):
        """
        Names the file behind an execveat call with an empty path
        """
        probes.context.open_fd = probes.directory("/usr/bin/dash")

        event = _fire(probes, "execveat", STUB_OPEN_FD, b"")

        assert event.filename == "/usr/bin/dash"

    @pytest.mark.parametrize(
        "mounts",
        [
            ["/var"],
            ["/var/log"],
            ["/var",
             "/var/log"],
            ["/var/log",
             "/var/log"],
        ],
    )
    def test_path_continues_above_a_mount_point(self, probes, mounts):
        """
        Includes the directories a filesystem is mounted under
        """
        probes.context.cwd = probes.directory("/var/log", mounts)

        event = _fire(probes, "openat", AT_FDCWD, b"syslog", 0)

        assert event.filename == "/var/log/syslog"

    def test_very_deep_directory_leaves_the_path_relative(self, probes):
        """
        Never presents a path with missing parents as a full one
        """
        probes.context.cwd = probes.directory("/a/b/c/d/e/f/g/h/i/j/k/l/m/n")

        event = _fire(probes, "openat", AT_FDCWD, b"file", 0)

        assert event.filename.endswith("/m/n/file")
        assert not event.filename.startswith("/")

    @pytest.mark.parametrize(
        ("length",
         "mark"),
        [
            (DIR_NAME_LEN - 2,
             ""),
            (DIR_NAME_LEN - 1,
             "..."),
            (DIR_NAME_LEN,
             "..."),
        ],
    )
    def test_directory_name_that_may_be_cut_is_marked(self, probes, length, mark):
        """
        Never presents the start of a long name as the whole name
        """
        name = "pod-" + "x" * (length - 4)
        probes.context.cwd = probes.directory(f"/var/log/{name}/web")

        event = _fire(probes, "unlinkat", AT_FDCWD, b"0.log", 0)

        kept = name[: DIR_NAME_LEN - 1]
        assert event.filename == f"/var/log/{kept}{mark}/web/0.log"

    def test_unknown_descriptor_leaves_the_name_alone(self, probes):
        """
        Survives a descriptor the process does not have
        """
        event = _fire(probes, "openat", STUB_OPEN_FD + 1, b"file", 0)

        assert event.filename == "file"

    def test_unreadable_name_is_reported_empty(self, probes):
        """
        Does not mistake the working directory for the file
        """
        probes.context.cwd = probes.directory("/etc/cron.d")

        event = _fire(probes, "openat", AT_FDCWD, 0, os.O_WRONLY)

        assert event.filename == ""
