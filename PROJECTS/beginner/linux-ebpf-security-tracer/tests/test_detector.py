"""
©AngelaMos | 2026
test_detector.py

Tests every detection rule with events built by hand

Most rules get an event that must raise them and a similar one that must not.
An exec event names the calling program in comm, as the kernel does. With the
new program in its place, a broken reverse shell rule could pass here and fail
on every real system.

Tests:
  D001 to D005, D009, D010 - Rules for a single event
  D007, D008 - Files written to or moved into cron and systemd directories
  D006 - Connection and shell in either order, harmless lookalikes, time window

Connects to:
  detector.py - DetectionEngine
  config.py - length of the window and of the history
  conftest.py - make_event
"""
from __future__ import annotations

import socket

import pytest

from src.config import CORRELATION_WINDOW_SEC, MAX_EVENTS_PER_PID
from src.detector import DetectionEngine


MOVED_FILES = {
    "/etc/cron.d/backdoor": "Persistence via Cron",
    "/etc/systemd/system/evil.service": "Persistence via Systemd",
    "/tmp/notes": None,
}

EMPTIED_FILES = {
    "/var/log/syslog": "Log Tampering",
    "/var/lib/app/state": None,
}

TYPED_COMMANDS = {
    "ls": socket.AF_UNIX,
    "curl": socket.AF_INET,
    "ssh": socket.AF_INET6,
}


class TestPrivilegeEscalation:
    """
    Tests for D001 privilege escalation detection
    """
    def test_setuid_zero_by_nonroot(self, make_event):
        """
        Detects setuid(0) from non-root UID
        """
        engine = DetectionEngine()
        event = make_event(
            event_type = "setuid",
            category = "privilege",
            uid = 1000,
            target_uid = 0,
        )
        result = engine.evaluate(event)
        assert result.detection == "Privilege Escalation"
        assert result.severity == "CRITICAL"
        assert result.detection_id == "D001"

    def test_setuid_zero_by_root_ignored(self, make_event):
        """
        Allows setuid(0) when already root
        """
        engine = DetectionEngine()
        event = make_event(
            event_type = "setuid",
            category = "privilege",
            uid = 0,
            target_uid = 0,
        )
        result = engine.evaluate(event)
        assert result.detection is None

    def test_setuid_nonzero_ignored(self, make_event):
        """
        Allows setuid to non-root UIDs
        """
        engine = DetectionEngine()
        event = make_event(
            event_type = "setuid",
            category = "privilege",
            uid = 1000,
            target_uid = 1001,
        )
        result = engine.evaluate(event)
        assert result.detection is None


class TestSensitiveFileRead:
    """
    Tests for D002 sensitive file read detection
    """
    def test_shadow_read_nonroot(self, make_event):
        """
        Detects /etc/shadow access by non-root
        """
        engine = DetectionEngine()
        event = make_event(
            event_type = "openat",
            category = "file",
            uid = 1000,
            filename = "/etc/shadow",
        )
        result = engine.evaluate(event)
        assert result.detection == "Sensitive File Read"
        assert result.severity == "MEDIUM"

    def test_shadow_read_root_ignored(self, make_event):
        """
        Allows /etc/shadow access by root
        """
        engine = DetectionEngine()
        event = make_event(
            event_type = "openat",
            category = "file",
            uid = 0,
            filename = "/etc/shadow",
        )
        result = engine.evaluate(event)
        assert result.detection is None

    def test_gshadow_read_nonroot(self, make_event):
        """
        Detects /etc/gshadow access by non-root
        """
        engine = DetectionEngine()
        event = make_event(
            event_type = "openat",
            category = "file",
            uid = 1000,
            filename = "/etc/gshadow",
        )
        result = engine.evaluate(event)
        assert result.detection == "Sensitive File Read"

    def test_shadow_write_not_read_detection(self, make_event):
        """
        Write to sensitive file does not trigger read detection
        """
        engine = DetectionEngine()
        event = make_event(
            event_type = "openat",
            category = "file",
            uid = 1000,
            filename = "/etc/shadow",
            flags = 1,
        )
        result = engine.evaluate(event)
        assert result.detection != "Sensitive File Read"


class TestSSHKeyAccess:
    """
    Tests for D003 SSH key access detection
    """
    def test_ssh_private_key(self, make_event):
        """
        Detects SSH private key file access
        """
        engine = DetectionEngine()
        event = make_event(
            event_type = "openat",
            category = "file",
            filename = "/home/user/.ssh/id_rsa",
        )
        result = engine.evaluate(event)
        assert result.detection == "SSH Key Access"
        assert result.mitre_id == "T1552.004"

    def test_authorized_keys(self, make_event):
        """
        Detects authorized_keys access
        """
        engine = DetectionEngine()
        event = make_event(
            event_type = "openat",
            category = "file",
            filename = "/root/.ssh/authorized_keys",
        )
        result = engine.evaluate(event)
        assert result.detection == "SSH Key Access"

    @pytest.mark.parametrize("comm", ["sshd", "sshd-session"])
    def test_sshd_authorized_keys_ignored(self, make_event, comm):
        """
        Allows the SSH server to read authorized_keys
        """
        engine = DetectionEngine()
        event = make_event(
            event_type = "openat",
            category = "file",
            comm = comm,
            filename = "/root/.ssh/authorized_keys",
        )
        result = engine.evaluate(event)
        assert result.detection is None

    def test_ssh_agent_key_ignored(self, make_event):
        """
        Allows ssh-agent to access private keys
        """
        engine = DetectionEngine()
        event = make_event(
            event_type = "openat",
            category = "file",
            comm = "ssh-agent",
            filename = "/home/user/.ssh/id_ed25519",
        )
        result = engine.evaluate(event)
        assert result.detection is None


class TestProcessInjection:
    """
    Tests for D004 ptrace-based injection detection
    """
    def test_ptrace_attach(self, make_event):
        """
        Detects PTRACE_ATTACH calls
        """
        engine = DetectionEngine()
        event = make_event(
            event_type = "ptrace",
            category = "system",
            ptrace_request = 16,
            target_pid = 1234,
        )
        result = engine.evaluate(event)
        assert result.detection == "Process Injection"
        assert result.mitre_id == "T1055.008"

    def test_ptrace_setregs(self, make_event):
        """
        Detects PTRACE_SETREGS calls
        """
        engine = DetectionEngine()
        event = make_event(
            event_type = "ptrace",
            category = "system",
            ptrace_request = 13,
            target_pid = 1234,
        )
        result = engine.evaluate(event)
        assert result.detection == "Process Injection"

    def test_ptrace_traceme_ignored(self, make_event):
        """
        Ignores PTRACE_TRACEME (normal debugging)
        """
        engine = DetectionEngine()
        event = make_event(
            event_type = "ptrace",
            category = "system",
            ptrace_request = 0,
            target_pid = 0,
        )
        result = engine.evaluate(event)
        assert result.detection is None


class TestKernelModule:
    """
    Tests for D005 kernel module load detection
    """
    def test_init_module(self, make_event):
        """
        Detects init_module calls
        """
        engine = DetectionEngine()
        event = make_event(
            event_type = "init_module",
            category = "system",
        )
        result = engine.evaluate(event)
        assert result.detection == "Kernel Module Load"
        assert result.severity == "HIGH"


class TestPersistence:
    """
    Tests for D007/D008 persistence detection
    """
    def test_cron_write(self, make_event):
        """
        Detects writes to cron directories
        """
        engine = DetectionEngine()
        event = make_event(
            event_type = "openat",
            category = "file",
            filename = "/etc/cron.d/backdoor",
            flags = 1,
        )
        result = engine.evaluate(event)
        assert result.detection == "Persistence via Cron"

    def test_systemd_write(self, make_event):
        """
        Detects writes to systemd unit directories
        """
        engine = DetectionEngine()
        event = make_event(
            event_type = "openat",
            category = "file",
            filename = "/etc/systemd/system/evil.service",
            flags = 1,
        )
        result = engine.evaluate(event)
        assert result.detection == "Persistence via Systemd"

    @pytest.mark.parametrize(("filename", "detection"), MOVED_FILES.items())
    def test_file_moved_into_place(self, make_event, filename, detection):
        """
        Detects files renamed into cron and systemd directories
        """
        engine = DetectionEngine()
        event = make_event(
            event_type = "renameat2",
            category = "file",
            comm = "mv",
            filename = filename,
        )
        result = engine.evaluate(event)
        assert result.detection == detection

    def test_cron_read_ignored(self, make_event):
        """
        Allows reads from cron directories
        """
        engine = DetectionEngine()
        event = make_event(
            event_type = "openat",
            category = "file",
            filename = "/etc/cron.d/something",
            flags = 0,
        )
        result = engine.evaluate(event)
        assert result.detection is None


class TestLogTampering:
    """
    Tests for D009 log tampering detection
    """
    def test_log_truncation(self, make_event):
        """
        Detects log file truncation
        """
        engine = DetectionEngine()
        event = make_event(
            event_type = "openat",
            category = "file",
            filename = "/var/log/auth.log",
            flags = 512,
        )
        result = engine.evaluate(event)
        assert result.detection == "Log Tampering"

    def test_log_deletion(self, make_event):
        """
        Detects log file deletion
        """
        engine = DetectionEngine()
        event = make_event(
            event_type = "unlinkat",
            category = "file",
            filename = "/var/log/syslog",
        )
        result = engine.evaluate(event)
        assert result.detection == "Log Tampering"

    @pytest.mark.parametrize(("filename", "detection"), EMPTIED_FILES.items())
    def test_file_emptied_in_place(self, make_event, filename, detection):
        """
        Detects logs emptied without opening them for truncation
        """
        engine = DetectionEngine()
        event = make_event(
            event_type = "truncate",
            category = "file",
            filename = filename,
        )
        result = engine.evaluate(event)
        assert result.detection == detection


class TestReverseShell:
    """
    Tests for D006 reverse shell correlation detection
    """
    SERVICE = 2000
    CHILD = 2001
    SIBLING = 2002

    def _connect(
        self,
        make_event,
        comm = "python3",
        pid = SERVICE,
        ppid = 1,
        family = socket.AF_INET,
        kind = socket.SOCK_STREAM,
    ):
        """
        Build a connection as the kernel reports it
        """
        return make_event(
            event_type = "connect",
            category = "network",
            pid = pid,
            ppid = ppid,
            comm = comm,
            protocol = family,
            socket_type = kind,
        )

    def _exec(
        self,
        make_event,
        filename,
        comm = "python3",
        pid = SERVICE,
        ppid = 1,
    ):
        """
        Build an exec, where comm is still the name of the caller
        """
        return make_event(
            event_type = "execve",
            category = "process",
            pid = pid,
            ppid = ppid,
            comm = comm,
            filename = filename,
        )

    def _exec_in_child(self, make_event, filename, comm = "python3", pid = CHILD):
        """
        Build an exec by a process that the service has forked
        """
        return self._exec(
            make_event,
            filename,
            comm = comm,
            pid = pid,
            ppid = self.SERVICE,
        )

    @pytest.mark.parametrize("family", [socket.AF_INET, socket.AF_INET6])
    def test_connected_process_becomes_a_shell(self, make_event, family):
        """
        Detects a program that connects and then execs a shell
        """
        engine = DetectionEngine()
        engine.evaluate(self._connect(make_event, family = family))

        result = engine.evaluate(self._exec(make_event, "/bin/sh"))

        assert result.detection == "Reverse Shell"
        assert result.severity == "CRITICAL"

    def test_connected_process_starts_a_shell(self, make_event):
        """
        Detects a shell started as the child of a connected program
        """
        engine = DetectionEngine()
        engine.evaluate(self._connect(make_event))

        result = engine.evaluate(self._exec_in_child(make_event, "/bin/bash"))

        assert result.detection == "Reverse Shell"

    def test_program_connects_after_starting_a_shell(self, make_event):
        """
        Detects a program that has its shell ready before it connects
        """
        engine = DetectionEngine()
        engine.evaluate(self._exec_in_child(make_event, "/bin/sh"))

        result = engine.evaluate(self._connect(make_event))

        assert result.detection == "Reverse Shell"

    def test_running_shell_opens_a_connection(self, make_event):
        """
        Detects a shell that connects by itself through /dev/tcp
        """
        engine = DetectionEngine()

        result = engine.evaluate(self._connect(make_event, comm = "bash"))

        assert result.detection == "Reverse Shell"

    @pytest.mark.parametrize("comm", ["bash", "worker"])
    def test_new_shell_opens_a_connection(self, make_event, comm):
        """
        Detects a new shell that connects, even if it has renamed itself
        """
        engine = DetectionEngine()
        engine.evaluate(self._exec(make_event, "/bin/bash", comm = "cron"))

        result = engine.evaluate(self._connect(make_event, comm = comm))

        assert result.detection == "Reverse Shell"

    def test_shell_runs_a_script_without_an_interpreter_line(self, make_event):
        """
        Detects a shell that reads the script itself after its exec failed
        """
        engine = DetectionEngine()
        engine.evaluate(self._exec(make_event, "/tmp/payload", comm = "bash"))

        result = engine.evaluate(self._connect(make_event, comm = "bash"))

        assert result.detection == "Reverse Shell"

    def test_shell_without_connect(self, make_event):
        """
        Normal shell execution is not flagged
        """
        engine = DetectionEngine()

        result = engine.evaluate(self._exec(make_event, "/bin/bash", comm = "sshd"))

        assert result.detection is None

    def test_connect_then_nonshell(self, make_event):
        """
        Non-shell execution after connect is not flagged
        """
        engine = DetectionEngine()
        engine.evaluate(self._connect(make_event))

        result = engine.evaluate(self._exec(make_event, "/usr/bin/id"))

        assert result.detection is None

    def test_local_socket_then_shell(self, make_event):
        """
        A connection to a local service does not make a shell suspicious
        """
        engine = DetectionEngine()
        engine.evaluate(self._connect(make_event, comm = "su", family = socket.AF_UNIX))

        result = engine.evaluate(self._exec(make_event, "/bin/bash", comm = "su"))

        assert result.detection is None

    def test_name_lookup_then_shell(self, make_event):
        """
        The UDP sockets of a name lookup do not make a shell suspicious
        """
        engine = DetectionEngine()
        lookup = self._connect(make_event, comm = "sudo", kind = socket.SOCK_DGRAM)
        engine.evaluate(lookup)

        result = engine.evaluate(self._exec(make_event, "/bin/sh", comm = "sudo"))

        assert result.detection is None

    @pytest.mark.parametrize(("program", "family"), TYPED_COMMANDS.items())
    def test_command_typed_in_a_shell(self, make_event, program, family):
        """
        Programs started from a shell may use the network
        """
        engine = DetectionEngine()

        started = engine.evaluate(
            self._exec(make_event,
                       f"/usr/bin/{program}",
                       comm = "bash")
        )
        connected = engine.evaluate(
            self._connect(make_event,
                          comm = program,
                          family = family)
        )

        assert started.detection is None
        assert connected.detection is None

    @pytest.mark.parametrize("shell_connected", [False, True])
    def test_shell_replaced_by_a_client(self, make_event, shell_connected):
        """
        Judges a connection by the program that makes it
        """
        engine = DetectionEngine()
        engine.evaluate(self._exec(make_event, "/bin/sh", comm = "cron"))
        if shell_connected:
            engine.evaluate(self._connect(make_event, comm = "sh"))
        engine.evaluate(self._exec(make_event, "/usr/bin/curl", comm = "sh"))

        result = engine.evaluate(self._connect(make_event, comm = "curl"))

        assert result.detection is None

    def test_script_replaced_by_a_client(self, make_event):
        """
        A shell the script used does not count for the program it turns into
        """
        engine = DetectionEngine()
        engine.evaluate(self._exec_in_child(make_event, "/bin/sh", comm = "start.sh"))
        engine.evaluate(self._exec(make_event, "/usr/bin/curl", comm = "start.sh"))

        result = engine.evaluate(self._connect(make_event, comm = "curl"))

        assert result.detection is None

    def test_client_next_to_a_shell(self, make_event):
        """
        Programs typed after a shell script may use the network
        """
        engine = DetectionEngine()
        script = self._exec_in_child(
            make_event,
            "/bin/sh",
            comm = "bash",
            pid = self.SIBLING,
        )
        engine.evaluate(script)
        engine.evaluate(self._exec_in_child(make_event, "/usr/bin/curl", comm = "bash"))

        result = engine.evaluate(
            self._connect(
                make_event,
                comm = "curl",
                pid = self.CHILD,
                ppid = self.SERVICE,
            )
        )

        assert result.detection is None

    def test_other_children_do_not_hide_the_shell(self, make_event):
        """
        Remembers the shell when the program starts something else as well
        """
        engine = DetectionEngine()
        engine.evaluate(self._exec_in_child(make_event, "/bin/sh"))
        engine.evaluate(
            self._exec_in_child(make_event,
                                "/usr/bin/id",
                                pid = self.SIBLING)
        )

        result = engine.evaluate(self._connect(make_event))

        assert result.detection == "Reverse Shell"

    def test_unrelated_events_do_not_hide_the_connection(self, make_event):
        """
        Remembers the connection however busy the process is
        """
        engine = DetectionEngine()
        engine.evaluate(self._connect(make_event))
        for _ in range(MAX_EVENTS_PER_PID):
            engine.evaluate(
                make_event(
                    event_type = "openat",
                    category = "file",
                    pid = self.SERVICE,
                    filename = "/dev/null",
                )
            )

        result = engine.evaluate(self._exec(make_event, "/bin/sh"))

        assert result.detection == "Reverse Shell"

    def test_repeated_execs_do_not_hide_the_connection(self, make_event):
        """
        Remembers the connection when the process keeps restarting itself
        """
        engine = DetectionEngine()
        engine.evaluate(self._connect(make_event))
        for _ in range(MAX_EVENTS_PER_PID):
            engine.evaluate(self._exec(make_event, "/usr/bin/python3"))

        result = engine.evaluate(self._exec(make_event, "/bin/sh"))

        assert result.detection == "Reverse Shell"

    @pytest.mark.parametrize("child", [False, True])
    def test_connection_outside_the_window(self, make_event, monkeypatch, child):
        """
        An old connection does not make a new shell suspicious
        """
        clock = [1000.0]
        monkeypatch.setattr("src.detector.time.monotonic", lambda: clock[0])
        engine = DetectionEngine()
        engine.evaluate(self._connect(make_event))
        clock[0] += CORRELATION_WINDOW_SEC + 1

        result = engine.evaluate(
            self._exec(
                make_event,
                "/bin/sh",
                pid = self.CHILD if child else self.SERVICE,
                ppid = self.SERVICE if child else 1,
            )
        )

        assert result.detection is None

    def test_shell_outside_the_window(self, make_event, monkeypatch):
        """
        A shell started long ago does not make a new connection suspicious
        """
        clock = [1000.0]
        monkeypatch.setattr("src.detector.time.monotonic", lambda: clock[0])
        engine = DetectionEngine()
        engine.evaluate(self._exec_in_child(make_event, "/bin/sh"))
        clock[0] += CORRELATION_WINDOW_SEC + 1

        result = engine.evaluate(self._connect(make_event))

        assert result.detection is None


class TestMount:
    """
    Tests for D010 suspicious mount detection
    """
    def test_mount_detected(self, make_event):
        """
        Detects mount syscalls
        """
        engine = DetectionEngine()
        event = make_event(
            event_type = "mount",
            category = "system",
            filename = "/dev/sda1",
        )
        result = engine.evaluate(event)
        assert result.detection == "Suspicious Mount"
        assert result.severity == "HIGH"
