"""
©AngelaMos | 2026
detector.py

Detection engine that checks every event against the rules D001 to D010

Nine rules judge a single event. D006, the reverse shell, matches when a shell
opens a TCP connection, or when a process opens one and starts a shell within
ten seconds, in either order. So the engine remembers the TCP connections and
the last exec of each process. An exec event still has the name of the caller,
which is why the path of the new program decides whether it is a shell.

Key exports:
  DetectionEngine - evaluate() puts the first matching rule on the event

Connects to:
  config.py - rule metadata, paths, shell names and the time window
  processor.py - TracerEvent
  main.py - evaluates every event of the loaded probes, before the filters
"""
from __future__ import annotations

import socket
import time
from collections import deque

from .config import (
    CORRELATION_WINDOW_SEC,
    CREDENTIAL_ACCESS_ALLOWLIST,
    CREDENTIAL_PATHS,
    DETECTION_RULES,
    INTERNET_FAMILIES,
    LOG_PATHS,
    MAX_EVENTS_PER_PID,
    PERSISTENCE_CRON_PATHS,
    PERSISTENCE_SYSTEMD_PATHS,
    PTRACE_ATTACH,
    PTRACE_SEIZE,
    PTRACE_SETREGS,
    SENSITIVE_READ_PATHS,
    SHELL_BINARIES,
    SWEEP_INTERVAL,
    DetectionRule,
)
from .processor import TracerEvent


def _apply_detection(
    event: TracerEvent,
    rule: DetectionRule,
) -> TracerEvent:
    """
    Stamp a detection onto an event
    """
    event.severity = rule.severity
    event.detection = rule.name
    event.detection_id = rule.rule_id
    event.mitre_id = rule.mitre_id
    return event


def _path_matches(
    filepath: str,
    patterns: tuple[str,
                    ...],
) -> bool:
    """
    Check if a filepath starts with any pattern
    """
    for pattern in patterns:
        if filepath.startswith(pattern):
            return True
    return False


def _path_contains(
    filepath: str,
    patterns: tuple[str,
                    ...],
) -> bool:
    """
    Check if a filepath contains any pattern
    """
    for pattern in patterns:
        if pattern in filepath:
            return True
    return False


O_WRONLY = 1
O_RDWR = 2
O_TRUNC = 512
O_CREAT = 64


def _is_write_flags(flags: int) -> bool:
    """
    Determine if openat flags indicate a write operation
    """
    return bool(flags & (O_WRONLY | O_RDWR))


def _is_shell(path: str) -> bool:
    """
    Check if an executable path names a shell
    """
    return path.rsplit("/", 1)[-1] in SHELL_BINARIES


def _is_tcp_connect(event: TracerEvent) -> bool:
    """
    Check if an event connects a TCP socket over IPv4 or IPv6
    """
    return (
        event.event_type == "connect" and event.protocol in INTERNET_FAMILIES
        and event.socket_type == socket.SOCK_STREAM
    )


class DetectionEngine:
    """
    Evaluates events against detection rules
    """
    def __init__(self) -> None:
        """
        Initialize event history for correlation
        """
        self._history: dict[int, deque[TracerEvent]] = {}
        self._event_count = 0

    def _remember(self, event: TracerEvent) -> None:
        """
        Keep connections and the last exec, which a shell shares with its parent
        """
        is_exec = event.event_type == "execve"
        if not is_exec and not _is_tcp_connect(event):
            return

        pids = [event.pid]
        if is_exec and _is_shell(event.filename):
            pids.append(event.ppid)

        for pid in pids:
            hist = self._history.setdefault(pid, deque(maxlen = MAX_EVENTS_PER_PID))
            if is_exec and hist and hist[-1].event_type == "execve":
                hist.pop()
            hist.append(event)

    def _prune_history(self, pid: int) -> None:
        """
        Remove stale events outside the correlation window
        """
        if pid not in self._history:
            return

        cutoff = time.monotonic() - CORRELATION_WINDOW_SEC
        hist = self._history[pid]

        while hist and hist[0].extra.get("_mono_time", 0) < cutoff:
            hist.popleft()

        if not hist:
            del self._history[pid]

    def _sweep_stale(self) -> None:
        """
        Remove all PIDs with only expired events
        """
        cutoff = time.monotonic() - CORRELATION_WINDOW_SEC
        stale_pids = [
            pid for pid, hist in self._history.items()
            if not hist or hist[-1].extra.get("_mono_time", 0) < cutoff
        ]
        for pid in stale_pids:
            del self._history[pid]

    def evaluate(
        self,
        event: TracerEvent,
    ) -> TracerEvent:
        """
        Run all detection rules against an event
        """
        event.extra["_mono_time"] = time.monotonic()
        self._prune_history(event.pid)
        self._prune_history(event.ppid)

        det = self._check_stateless(event)
        if det is None:
            det = self._check_stateful(event)

        self._remember(event)

        self._event_count += 1
        if self._event_count % SWEEP_INTERVAL == 0:
            self._sweep_stale()

        if det is not None:
            return _apply_detection(event, det)
        return event

    def _check_stateless(
        self,
        event: TracerEvent,
    ) -> DetectionRule | None:
        """
        Check single-event detection rules
        """
        if event.event_type == "setuid":
            if event.target_uid == 0 and event.uid != 0:
                return DETECTION_RULES["D001"]

        if event.event_type == "openat":
            filename = event.filename

            if _path_matches(filename, SENSITIVE_READ_PATHS):
                if (event.uid != 0 and not _is_write_flags(event.flags)):
                    return DETECTION_RULES["D002"]

            if _path_contains(filename, CREDENTIAL_PATHS):
                if event.comm not in CREDENTIAL_ACCESS_ALLOWLIST:
                    return DETECTION_RULES["D003"]

            if _is_write_flags(event.flags):
                if _path_matches(filename, PERSISTENCE_CRON_PATHS):
                    return DETECTION_RULES["D007"]

                if _path_matches(filename, PERSISTENCE_SYSTEMD_PATHS):
                    return DETECTION_RULES["D008"]

            if _path_matches(filename, LOG_PATHS):
                if event.flags & O_TRUNC:
                    return DETECTION_RULES["D009"]

        if event.event_type == "renameat2":
            if _path_matches(event.filename, PERSISTENCE_CRON_PATHS):
                return DETECTION_RULES["D007"]

            if _path_matches(event.filename, PERSISTENCE_SYSTEMD_PATHS):
                return DETECTION_RULES["D008"]

        if event.event_type in ("unlinkat", "truncate"):
            if _path_matches(event.filename, LOG_PATHS):
                return DETECTION_RULES["D009"]

        if event.event_type == "ptrace":
            if event.ptrace_request in (
                    PTRACE_ATTACH,
                    PTRACE_SEIZE,
                    PTRACE_SETREGS,
            ):
                return DETECTION_RULES["D004"]

        if event.event_type == "init_module":
            return DETECTION_RULES["D005"]

        if event.event_type == "mount":
            return DETECTION_RULES["D010"]

        return None

    def _check_stateful(
        self,
        event: TracerEvent,
    ) -> DetectionRule | None:
        """
        Check multi-event correlation rules
        """
        if event.event_type == "execve" and _is_shell(event.filename):
            for pid in (event.pid, event.ppid):
                if any(_is_tcp_connect(e) for e in self._history.get(pid, ())):
                    return DETECTION_RULES["D006"]

        if _is_tcp_connect(event) and self._has_shell(event):
            return DETECTION_RULES["D006"]

        return None

    def _has_shell(self, event: TracerEvent) -> bool:
        """
        Check if the process behind an event is a shell or has just started one
        """
        if event.comm in SHELL_BINARIES:
            return True

        for past in reversed(self._history.get(event.pid, ())):
            if past.event_type == "execve":
                return _is_shell(past.filename)
        return False
