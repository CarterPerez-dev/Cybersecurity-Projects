"""
©AngelaMos | 2026
test_loader.py

Tests in which order TracerLoader delivers events, and when it stops

FakeBPF takes the place of BCC and hands out the records of a test. Callbacks of
the test take the place of on_event() in main.py.

Tests:
  A connection arrives before a later exec, which another tracer reports
  A signal, a closed output and an exit in the callback end the polling
  Without the BCC bindings, the error names install.sh

Connects to:
  loader.py - TracerLoader
  conftest.py - fake_bcc
  detector.py, processor.py, renderer.py - used by the callbacks
"""
from __future__ import annotations

import contextlib
import os
import signal
import socket
import sys

import pytest

from src.config import EventType
from src.detector import DetectionEngine
from src.loader import TracerLoader
from src.processor import RawEvent, parse_raw_event
from src.renderer import JsonRenderer


REFILL_LIMIT = 100


class TestEventOrder:
    """
    Tests for delivery order across tracers
    """
    def test_connect_is_evaluated_before_the_later_exec(self, fake_bcc):
        """
        Delivers events from different tracers in kernel order
        """
        connect = RawEvent(
            event_type = EventType.CONNECT,
            pid = 100,
            comm = b"bash",
            protocol = socket.AF_INET,
            socket_type = socket.SOCK_STREAM,
        )
        child_exec = RawEvent(
            event_type = EventType.EXECVE,
            pid = 101,
            ppid = 100,
            comm = b"bash",
            filename = b"/bin/bash",
        )
        fake_bcc.submitted.extend([("connect", connect), ("execve", child_exec)])
        engine = DetectionEngine()
        events = []

        loader = TracerLoader(
            "all",
            lambda *sample: events.append(engine.evaluate(parse_raw_event(*sample))),
        )
        loader.load()
        loader.poll()

        assert [event.event_type for event in events] == ["connect", "execve"]
        assert events[1].detection_id == "D006"


class TestPolling:
    """
    Tests for the conditions that end polling
    """
    def test_stop_signal_ends_a_ring_that_never_empties(self, fake_bcc):
        """
        Returns after a signal while records keep arriving
        """
        delivered = []

        def on_event(ctx, data, size):
            delivered.append(size)
            if len(delivered) == 3:
                signal.raise_signal(signal.SIGINT)
            if len(delivered) < REFILL_LIMIT:
                fake_bcc.loaded[0].records.append(RawEvent())

        fake_bcc.submitted.append(("openat", RawEvent()))
        loader = TracerLoader("file", on_event)
        loader.load()
        loader.poll()

        assert len(delivered) == 3

    def test_closed_output_stops_the_tracer(self, fake_bcc):
        """
        Stops at the first event nobody can read and reports it
        """
        reader, writer = os.pipe()
        os.close(reader)
        stream = os.fdopen(writer, "w")
        renderer = JsonRenderer(stream = stream)
        delivered = []

        def on_event(ctx, data, size):
            delivered.append(size)
            renderer.render(parse_raw_event(ctx, data, size))

        fake_bcc.submitted.extend([("setuid", RawEvent())] * 5)
        loader = TracerLoader("privilege", on_event)
        loader.load()
        with pytest.raises(BrokenPipeError):
            loader.poll()
        with contextlib.suppress(BrokenPipeError):
            stream.close()

        assert len(delivered) == 1

    def test_exit_requested_while_rendering_is_honored(self, fake_bcc):
        """
        Ends the way Rich asks for when its console has lost its reader
        """
        delivered = []

        def on_event(ctx, data, size):
            delivered.append(size)
            sys.exit(1)

        fake_bcc.submitted.extend([("setuid", RawEvent())] * 5)
        loader = TracerLoader("privilege", on_event)
        loader.load()
        with pytest.raises(SystemExit):
            loader.poll()

        assert len(delivered) == 1


class TestMissingBindings:
    """
    Tests for an environment without the BCC bindings
    """
    def test_missing_bcc_names_the_installer(self, monkeypatch, capsys):
        """
        Exits with the command that installs the bindings
        """
        monkeypatch.setitem(sys.modules, "bcc", None)
        loader = TracerLoader("all", lambda *sample: None)

        with pytest.raises(SystemExit) as stopped:
            loader.load()

        assert stopped.value.code == 1
        assert "./install.sh" in capsys.readouterr().err
