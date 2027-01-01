"""
©AngelaMos | 2026
processor.py

Turns ring buffer records into events and decides which of them are shown

RawEvent has to match struct event in common.c field by field. The filename of a
process or file event becomes a full, normalized path, which the rules compare.
It stays relative if the probe did not get as far as the root directory. The
watched processes choose the names, so bytes that are not UTF-8 are replaced.

Key exports:
  RawEvent, TracerEvent - Record of a probe, and what the rest of the tool uses
  parse_raw_event(), enrich_event() - Read a record, add the name of the parent
  should_include() - Applies the filters of the command line

Connects to:
  config.py - field sizes, event names and the order of severities
  main.py - calls all three functions
  detector.py, renderer.py - work with TracerEvent
"""
from __future__ import annotations

import ctypes
import os
import pwd
import socket
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import (
    CUT_NAME_SUFFIX,
    DIR_DEPTH,
    DIR_NAME_LEN,
    EVENT_TYPE_CATEGORIES,
    EVENT_TYPE_NAMES,
    MAX_FILENAME_LEN,
    SEVERITY_ORDER,
    TASK_COMM_LEN,
    Severity,
    TracerType,
)


class RawEvent(ctypes.Structure):
    """
    Mirrors the C struct event layout from eBPF programs
    """
    _fields_ = [
        ("timestamp_ns",
         ctypes.c_uint64),
        ("pid",
         ctypes.c_uint32),
        ("ppid",
         ctypes.c_uint32),
        ("uid",
         ctypes.c_uint32),
        ("gid",
         ctypes.c_uint32),
        ("event_type",
         ctypes.c_uint32),
        ("flags",
         ctypes.c_uint32),
        ("comm",
         ctypes.c_char * TASK_COMM_LEN),
        ("filename",
         ctypes.c_char * MAX_FILENAME_LEN),
        ("addr_v4",
         ctypes.c_uint32),
        ("port",
         ctypes.c_uint16),
        ("protocol",
         ctypes.c_uint16),
        ("target_uid",
         ctypes.c_uint32),
        ("target_gid",
         ctypes.c_uint32),
        ("ptrace_request",
         ctypes.c_uint32),
        ("target_pid",
         ctypes.c_uint32),
        ("socket_type",
         ctypes.c_uint32),
        ("dir",
         ctypes.c_char * DIR_NAME_LEN * DIR_DEPTH),
    ]


@dataclass
class TracerEvent:
    """
    Processed event with enriched metadata
    """
    timestamp: datetime
    event_type: str
    category: str
    pid: int
    ppid: int
    uid: int
    gid: int
    username: str
    comm: str
    filename: str
    addr_v4: str
    port: int
    protocol: int
    socket_type: int
    target_uid: int
    target_gid: int
    ptrace_request: int
    target_pid: int
    flags: int
    severity: Severity = "LOW"
    detection: str | None = None
    detection_id: str | None = None
    mitre_id: str | None = None
    extra: dict[str, Any] = field(default_factory = dict)


def _decode_comm(raw: bytes) -> str:
    """
    Decode a null-terminated comm field
    """
    return raw.split(b"\x00", 1)[0].decode("utf-8", errors = "replace")


def _decode_filename(raw: bytes) -> str:
    """
    Decode a null-terminated filename field
    """
    return raw.split(b"\x00", 1)[0].decode("utf-8", errors = "replace")


def _decode_directory(raw: bytes) -> str:
    """
    Decode a directory name and mark one that the probe may have cut off
    """
    name = _decode_filename(raw)
    if len(raw) == DIR_NAME_LEN - 1:
        name += CUT_NAME_SUFFIX
    return name


def _resolve_path(name: str, raw: RawEvent) -> str:
    """
    Join a relative name to the event's directory and normalize the path
    """
    path = name
    if not name.startswith("/"):
        parents = [_decode_directory(part.value) for part in raw.dir]
        path = "/".join(part for part in (*reversed(parents), name) if part)
        if not path.startswith("/"):
            return path

    resolved = "/" + os.path.normpath(path).lstrip("/")
    if name.endswith("/") and resolved != "/":
        return resolved + "/"
    return resolved


def _ipv4_to_str(addr: int) -> str:
    """
    Convert a 32-bit network-order IPv4 address to string
    """
    return ".".join(str((addr >> (i * 8)) & 0xFF) for i in range(4))


_UID_CACHE: dict[int, str] = {}


def _resolve_username(uid: int) -> str:
    """
    Resolve UID to username with caching
    """
    if uid in _UID_CACHE:
        return _UID_CACHE[uid]

    try:
        name = pwd.getpwuid(uid).pw_name
    except KeyError:
        name = str(uid)

    _UID_CACHE[uid] = name
    return name


_BOOT_NS = time.time_ns() - time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def _ktime_to_datetime(ktime_ns: int) -> datetime:
    """
    Convert kernel time since boot to wall clock
    """
    epoch_ns = _BOOT_NS + ktime_ns
    return datetime.fromtimestamp(epoch_ns / 1_000_000_000, tz = timezone.utc)


def parse_raw_event(
    ctx: Any,
    data: Any,
    size: int,
) -> TracerEvent:
    """
    Convert raw ring buffer bytes to a TracerEvent
    """
    raw = ctypes.cast(data, ctypes.POINTER(RawEvent)).contents

    etype = raw.event_type
    type_name = EVENT_TYPE_NAMES.get(etype, f"unknown_{etype}")
    category = EVENT_TYPE_CATEGORIES.get(etype, "unknown")

    filename = _decode_filename(raw.filename)
    if category in ("process", "file"):
        filename = _resolve_path(filename, raw)

    addr_v4 = ""
    if raw.protocol == socket.AF_INET:
        addr_v4 = _ipv4_to_str(raw.addr_v4)

    return TracerEvent(
        timestamp = _ktime_to_datetime(raw.timestamp_ns),
        event_type = type_name,
        category = category,
        pid = raw.pid,
        ppid = raw.ppid,
        uid = raw.uid,
        gid = raw.gid,
        username = _resolve_username(raw.uid),
        comm = _decode_comm(raw.comm),
        filename = filename,
        addr_v4 = addr_v4,
        port = raw.port,
        protocol = raw.protocol,
        socket_type = raw.socket_type,
        target_uid = raw.target_uid,
        target_gid = raw.target_gid,
        ptrace_request = raw.ptrace_request,
        target_pid = raw.target_pid,
        flags = raw.flags,
    )


def _resolve_parent_comm(ppid: int) -> str:
    """
    Read parent process name from /proc
    """
    comm_path = Path(f"/proc/{ppid}/comm")
    try:
        return _decode_comm(comm_path.read_bytes().removesuffix(b"\n"))
    except OSError:
        return ""


def enrich_event(event: TracerEvent) -> TracerEvent:
    """
    Add additional context from /proc filesystem
    """
    parent_comm = _resolve_parent_comm(event.ppid)
    if parent_comm:
        event.extra["parent_comm"] = parent_comm
    return event


def _kernel_comm(name: str) -> str:
    """
    Shorten a process name to the bytes the kernel keeps of it
    """
    return _decode_comm(os.fsencode(name)[: TASK_COMM_LEN - 1])


def should_include(
    event: TracerEvent,
    min_severity: Severity,
    pid_filter: int | None,
    comm_filter: str | None,
    tracer_type: TracerType,
    detections_only: bool,
) -> bool:
    """
    Determine if an event passes all active filters
    """
    if detections_only and event.detection is None:
        return False

    sev_val = SEVERITY_ORDER.get(event.severity, 0)
    min_val = SEVERITY_ORDER.get(min_severity, 0)
    if sev_val < min_val:
        return False

    if pid_filter is not None and event.pid != pid_filter:
        return False

    if comm_filter is not None and event.comm != _kernel_comm(comm_filter):
        return False

    if tracer_type != "all" and event.category != tracer_type:
        return False

    return True
