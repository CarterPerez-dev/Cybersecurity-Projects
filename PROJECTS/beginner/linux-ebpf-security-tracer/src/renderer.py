"""
©AngelaMos | 2026
renderer.py

Shows events as live lines, tables or JSON, and saves them to a file

A watched process can put terminal codes, line breaks or Rich markup into a
name. So the live and the table renderer escape what is not printable and hand
names to Rich as Text, which it does not read as markup. JSON keeps each name as
the rules saw it. Tables come for every 20 events, and for the rest at the end.

Key exports:
  create_renderer() - Returns a JsonRenderer, LiveRenderer or TableRenderer
  FileRenderer - Appends one line of JSON per event

Connects to:
  main.py - calls render() for every event that passes the filters
  processor.py - TracerEvent
  config.py - severity colors
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, TextIO

from rich.box import SIMPLE_HEAD
from rich.console import Console
from rich.table import Table
from rich.text import Text

from .config import (
    SEVERITY_COLORS,
    OutputFormat,
)
from .processor import TracerEvent


def _event_to_dict(event: TracerEvent) -> dict[str, Any]:
    """
    Serialize a TracerEvent to a JSON-compatible dict
    """
    d: dict[str,
            Any] = {
                "timestamp": event.timestamp.isoformat(),
                "event_type": event.event_type,
                "category": event.category,
                "pid": event.pid,
                "ppid": event.ppid,
                "uid": event.uid,
                "username": event.username,
                "comm": event.comm,
                "severity": event.severity,
            }

    if event.filename:
        d["filename"] = event.filename

    if event.addr_v4:
        d["dest_ip"] = event.addr_v4
        d["dest_port"] = event.port

    if event.event_type in ("setuid", "setgid"):
        d["target_uid"] = event.target_uid
        d["target_gid"] = event.target_gid

    if event.event_type == "ptrace":
        d["ptrace_request"] = event.ptrace_request
        d["target_pid"] = event.target_pid

    if event.detection:
        d["detection"] = event.detection
        d["detection_id"] = event.detection_id
        d["mitre_id"] = event.mitre_id

    parent_comm = event.extra.get("parent_comm")
    if parent_comm:
        d["parent_comm"] = parent_comm

    return d


def _printable(text: str) -> str:
    """
    Escape characters that a terminal would obey or hide
    """
    return "".join(
        char if char.isprintable() else char.encode("unicode_escape").decode("ascii")
        for char in text
    )


def _format_detail(event: TracerEvent) -> str:
    """
    Describe what the event acts on
    """
    if event.event_type == "setuid":
        return f"uid->{event.target_uid}"
    if event.event_type == "setgid":
        return f"gid->{event.target_gid}"
    if event.event_type == "ptrace":
        return f"req={event.ptrace_request} target={event.target_pid}"
    if event.addr_v4:
        return f"{event.addr_v4}:{event.port}"
    return event.filename


class JsonRenderer:
    """
    Outputs one JSON object per line
    """
    def __init__(
        self,
        stream: TextIO | None = None,
    ) -> None:
        """
        Initialize with output stream
        """
        self._stream = stream or sys.stdout

    def render(self, event: TracerEvent) -> None:
        """
        Write a single event as JSON
        """
        d = _event_to_dict(event)
        self._stream.write(json.dumps(d) + "\n")
        self._stream.flush()


class LiveRenderer:
    """
    Color-coded streaming output using Rich
    """
    def __init__(
        self,
        console: Console | None = None,
    ) -> None:
        """
        Initialize with Rich console
        """
        self._console = console or Console()

    def render(self, event: TracerEvent) -> None:
        """
        Print a color-coded event line
        """
        ts = event.timestamp.strftime("%H:%M:%S")
        color = SEVERITY_COLORS.get(event.severity, "white")

        sev = Text(f"{event.severity:8s}", style = color)

        line = Text()
        line.append(f"[{ts}] ")
        line.append_text(sev)
        line.append(f" {event.event_type:14s} ")
        line.append(f"pid={event.pid} "
                    f"comm={_printable(event.comm)} ")
        line.append(_printable(_format_detail(event)))

        if event.detection:
            det_text = Text(
                f" [{event.detection}]",
                style = "bold magenta",
            )
            line.append_text(det_text)

        self._console.print(line, soft_wrap = True)


class TableRenderer:
    """
    Periodic table summaries using Rich
    """
    def __init__(
        self,
        console: Console | None = None,
    ) -> None:
        """
        Initialize with Rich console and event buffer
        """
        self._console = console or Console()
        self._buffer: list[TracerEvent] = []
        self._flush_count = 20

    def render(self, event: TracerEvent) -> None:
        """
        Buffer events and flush as table periodically
        """
        self._buffer.append(event)
        if len(self._buffer) >= self._flush_count:
            self._flush()

    def _flush(self) -> None:
        """
        Render buffered events as a Rich table
        """
        if not self._buffer:
            return

        events, self._buffer = self._buffer, []

        table = Table(
            title = "eBPF Security Events",
            box = SIMPLE_HEAD,
            padding = 0,
        )
        for name in ("Time", "Severity", "Type", "PID", "Comm", "Detail", "Detection"):
            table.add_column(name, overflow = "fold")

        for ev in events:
            color = SEVERITY_COLORS.get(ev.severity, "white")
            ts = ev.timestamp.strftime("%H:%M:%S")

            table.add_row(
                ts,
                Text(ev.severity,
                     style = color),
                ev.event_type,
                str(ev.pid),
                Text(_printable(ev.comm)),
                Text(_printable(_format_detail(ev))),
                ev.detection or "",
            )

        self._console.print(table)

    def finalize(self) -> None:
        """
        Flush remaining events on shutdown
        """
        self._flush()


class FileRenderer:
    """
    Append JSON events to a file
    """
    def __init__(self, path: Path) -> None:
        """
        Open the output file, creating it if needed
        """
        self._fh = open(path, "a")

    def render(self, event: TracerEvent) -> None:
        """
        Append a single event as JSON to the file
        """
        d = _event_to_dict(event)
        self._fh.write(json.dumps(d) + "\n")
        self._fh.flush()

    def close(self) -> None:
        """
        Close the output file handle
        """
        self._fh.close()


def create_renderer(
    fmt: OutputFormat,
) -> JsonRenderer | LiveRenderer | TableRenderer:
    """
    Factory for the appropriate renderer
    """
    if fmt == "json":
        return JsonRenderer()
    if fmt == "table":
        return TableRenderer()
    return LiveRenderer()
