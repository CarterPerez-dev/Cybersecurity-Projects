"""
©AngelaMos | 2026
test_main.py

Tests the command line tool as a whole, on records that a test makes up

run_tracer starts the real Typer app, so the options, rules, filters and
renderers work together as they do for a user. Only BCC and root are faked.

Tests:
  TestStreams - Events on stdout, messages on stderr, odd names, a closed pipe
  TestEnrichment - Reads /proc for shown events only, and not with --no-enrich
  TestOutputFile - Path that cannot be used, save before display, full disk

Connects to:
  conftest.py - run_tracer, fake_bcc and rename_process
  main.py - VERSION, and two functions that the tests replace in it
  processor.py, renderer.py - RawEvent, enrich_event() and JsonRenderer
"""
from __future__ import annotations

import contextlib
import json
import os
from pathlib import Path

import pytest
from rich.text import Text

from src.config import EventType
from src.main import VERSION
from src.processor import RawEvent, enrich_event
from src.renderer import JsonRenderer


ESCALATION = RawEvent(
    event_type = EventType.SETUID,
    uid = 1000,
    target_uid = 0,
    ppid = os.getpid(),
)
ORDINARY_OPEN = RawEvent(event_type = EventType.OPENAT, filename = b"/tmp/notes")
MARKUP_OPEN = RawEvent(event_type = EventType.OPENAT, filename = b"/tmp/[/x]")
UNDECODABLE_OPEN = RawEvent(event_type = EventType.OPENAT, comm = b"\xff")
SHADOW_OPEN = RawEvent(
    event_type = EventType.OPENAT,
    uid = 1000,
    filename = b"/etc/shadow",
)
SHADOW_READS = 40


@pytest.fixture()
def closed_display(monkeypatch):
    """
    Show events on a pipe whose reader has already left
    """
    reader, writer = os.pipe()
    os.close(reader)
    stream = os.fdopen(writer, "w")
    monkeypatch.setattr("src.main.create_renderer", lambda _: JsonRenderer(stream))
    yield
    with contextlib.suppress(BrokenPipeError):
        stream.close()


class TestStreams:
    """
    Tests for what goes to stdout and what goes to stderr
    """
    def test_json_stdout_carries_only_events(self, run_tracer):
        """
        Lets another program parse every line of stdout
        """
        result = run_tracer(["-f", "json"], ("setuid", ESCALATION))

        events = [json.loads(line) for line in result.stdout.splitlines()]
        assert [event["detection_id"] for event in events] == ["D001"]

    def test_status_messages_go_to_stderr(self, run_tracer):
        """
        Keeps the banner and the closing message visible
        """
        result = run_tracer(["-f", "json"])

        assert "Press Ctrl+C to stop" in result.stderr
        assert "Tracer stopped" in result.stderr

    def test_version_goes_to_stdout(self, run_tracer):
        """
        Prints the requested version where a script can read it
        """
        result = run_tracer(["--version"])

        assert VERSION in Text.from_ansi(result.stdout).plain

    @pytest.mark.parametrize("output_format", ["live", "table"])
    def test_name_the_terminal_cannot_encode_hides_nothing(
        self,
        run_tracer,
        output_format,
    ):
        """
        Escapes the name and keeps showing the alerts after it
        """
        result = run_tracer(
            ["-f",
             output_format],
            ("openat",
             UNDECODABLE_OPEN),
            ("openat",
             SHADOW_OPEN),
            charset = "ascii",
        )

        assert r"\ufffd" in result.stdout
        assert "/etc/shadow" in result.stdout

    @pytest.mark.usefixtures("closed_display")
    def test_reader_that_left_is_not_an_error_message(self, run_tracer):
        """
        Ends without complaint when head has read enough
        """
        result = run_tracer([], ("setuid", ESCALATION))

        assert result.exit_code == 1
        assert "Error" not in result.stderr


class TestEnrichment:
    """
    Tests for reading /proc about an event
    """
    def test_only_shown_events_are_enriched(self, run_tracer, monkeypatch):
        """
        Reads nothing from /proc for events a filter drops
        """
        enriched = []

        def spy(event):
            enriched.append(event.event_type)
            return enrich_event(event)

        monkeypatch.setattr("src.main.enrich_event", spy)

        result = run_tracer(
            ["-f",
             "json",
             "--detections"],
            ("openat",
             ORDINARY_OPEN),
            ("setuid",
             ESCALATION),
        )

        assert enriched == ["setuid"]
        parent_comm = json.loads(result.stdout)["parent_comm"]
        assert parent_comm == Path("/proc/self/comm").read_text().strip()

    def test_enrichment_can_be_turned_off(self, run_tracer):
        """
        Leaves out everything that comes from /proc
        """
        result = run_tracer(["-f", "json", "--no-enrich"], ("setuid", ESCALATION))

        assert "parent_comm" not in json.loads(result.stdout)

    def test_undecodable_parent_name_hides_nothing(self, run_tracer, rename_process):
        """
        Shows the alert of a child whose parent's name is not valid UTF-8
        """
        rename_process(b"\xff")

        result = run_tracer(["-f", "json"], ("setuid", ESCALATION))

        event = json.loads(result.stdout)
        assert event["detection_id"] == "D001"
        assert event["parent_comm"] == "\ufffd"


class TestOutputFile:
    """
    Tests for the events written to --output
    """
    @pytest.mark.parametrize("target", ["missing/events.jsonl", "."])
    def test_unusable_path_is_rejected_before_tracing(
        self,
        run_tracer,
        fake_bcc,
        tmp_path,
        target,
    ):
        """
        Names the option at once instead of losing every event
        """
        result = run_tracer(["-o", str(tmp_path / target)], ("setuid", ESCALATION))

        assert result.exit_code == 2
        assert "--output" in Text.from_ansi(result.stderr).plain
        assert fake_bcc.loaded == []

    def test_file_is_not_created_without_root(self, run_tracer, monkeypatch, tmp_path):
        """
        Leaves nothing behind that a later run as root may not open
        """
        monkeypatch.setattr(os, "geteuid", lambda: 1000)
        log = tmp_path / "events.jsonl"

        result = run_tracer(["-o", str(log)])

        assert result.exit_code == 1
        assert not log.exists()

    def test_markup_in_a_path_stops_neither_output(self, run_tracer, tmp_path):
        """
        Keeps showing and saving alerts after a path full of brackets
        """
        log = tmp_path / "events.jsonl"

        result = run_tracer(
            ["-f",
             "table",
             "-o",
             str(log)],
            ("openat",
             MARKUP_OPEN),
            *[("openat",
               SHADOW_OPEN)] * SHADOW_READS,
        )

        saved = [json.loads(line)["filename"] for line in log.read_text().splitlines()]
        assert saved == ["/tmp/[/x]"] + ["/etc/shadow"] * SHADOW_READS
        assert result.stdout.count("/etc/shadow") == SHADOW_READS

    @pytest.mark.usefixtures("closed_display")
    def test_event_is_saved_even_if_it_cannot_be_shown(self, run_tracer, tmp_path):
        """
        Writes the file before the display that may be gone
        """
        log = tmp_path / "events.jsonl"

        run_tracer(["-o", str(log)], ("setuid", ESCALATION))

        assert json.loads(log.read_text())["detection_id"] == "D001"

    def test_full_disk_stops_the_tracer(self, run_tracer, fake_bcc):
        """
        Reports the first event that cannot be saved and ends
        """
        result = run_tracer(
            ["-f",
             "json",
             "-o",
             "/dev/full"],
            *[("setuid",
               ESCALATION)] * 5,
        )

        assert result.exit_code == 1
        assert result.stderr.count("No space left on device") == 1
        assert len(fake_bcc.loaded[0].records) == 4
