"""
©AngelaMos | 2026
test_renderer.py

Tests the text that the renderers produce

For the terminal, names hold cursor codes, line breaks and Rich markup, because
any watched process can choose such a name. FileRenderer is tested in
test_main.py, through the option -o.

Tests:
  _event_to_dict() - Which fields the JSON of an event has
  JsonRenderer - Valid JSON, one line per event
  LiveRenderer, TableRenderer - Escaped names, requested IDs, narrow terminals

Connects to:
  renderer.py - everything under test
  conftest.py - make_event
"""
from __future__ import annotations

import io
import json

import pytest
from rich.console import Console

from src.renderer import (
    JsonRenderer,
    LiveRenderer,
    TableRenderer,
    _event_to_dict,
)


TERMINAL_RENDERERS = (LiveRenderer, TableRenderer)

HOSTILE_NAME = "x\x1b[1A\x1b[2K\n\u202ey"
ESCAPED_NAME = r"x\x1b[1A\x1b[2K\n\u202ey"

MARKUP_NAMES = ("/srv/[slug]/page.tsx", "/tmp/[/x]", "/tmp/:warning:")

REQUESTED_IDS = {
    "uid->0": {
        "event_type": "setuid",
        "target_uid": 0
    },
    "gid->0": {
        "event_type": "setgid",
        "target_gid": 0
    },
    "req=0 target=0": {
        "event_type": "ptrace",
        "ptrace_request": 0
    },
    "req=16 target=1234": {
        "event_type": "ptrace",
        "ptrace_request": 16,
        "target_pid": 1234
    },
}

UNIT_PATH = "/etc/systemd/system/multi-user.target.wants/backup.service"
LONG_NAME = "#" * 60


class TestEventToDict:
    """
    Tests for event serialization
    """
    def test_basic_fields(self, make_event):
        """
        Serializes core event fields
        """
        event = make_event(
            event_type = "execve",
            pid = 1234,
            comm = "bash",
        )
        d = _event_to_dict(event)
        assert d["event_type"] == "execve"
        assert d["pid"] == 1234
        assert d["comm"] == "bash"
        assert "timestamp" in d

    def test_filename_included(self, make_event):
        """
        Includes filename when present
        """
        event = make_event(filename = "/usr/bin/ls")
        d = _event_to_dict(event)
        assert d["filename"] == "/usr/bin/ls"

    def test_filename_excluded_when_empty(self, make_event):
        """
        Omits filename when empty
        """
        event = make_event(filename = "")
        d = _event_to_dict(event)
        assert "filename" not in d

    def test_network_fields(self, make_event):
        """
        Includes network fields for connect events
        """
        event = make_event(
            event_type = "connect",
            addr_v4 = "10.0.0.1",
            port = 4444,
        )
        d = _event_to_dict(event)
        assert d["dest_ip"] == "10.0.0.1"
        assert d["dest_port"] == 4444

    def test_wildcard_bind_serialized(self, make_event):
        """
        Includes the port of a server listening on every interface
        """
        event = make_event(
            event_type = "bind",
            addr_v4 = "0.0.0.0",
            port = 4444,
        )
        d = _event_to_dict(event)
        assert d["dest_ip"] == "0.0.0.0"
        assert d["dest_port"] == 4444

    def test_detection_fields(self, make_event):
        """
        Includes detection metadata when present
        """
        event = make_event()
        event.detection = "Test Rule"
        event.detection_id = "D999"
        event.mitre_id = "T1234"
        d = _event_to_dict(event)
        assert d["detection"] == "Test Rule"
        assert d["detection_id"] == "D999"
        assert d["mitre_id"] == "T1234"

    def test_no_detection_fields_when_none(self, make_event):
        """
        Omits detection fields when no detection
        """
        event = make_event()
        d = _event_to_dict(event)
        assert "detection" not in d

    def test_setuid_zero_serialized(self, make_event):
        """
        Includes target_uid even when value is zero
        """
        event = make_event(
            event_type = "setuid",
            target_uid = 0,
        )
        d = _event_to_dict(event)
        assert "target_uid" in d
        assert d["target_uid"] == 0

    def test_ptrace_fields_serialized(self, make_event):
        """
        Includes ptrace fields for ptrace events
        """
        event = make_event(
            event_type = "ptrace",
            ptrace_request = 16,
            target_pid = 1234,
        )
        d = _event_to_dict(event)
        assert d["ptrace_request"] == 16
        assert d["target_pid"] == 1234


class TestJsonRenderer:
    """
    Tests for JSON output rendering
    """
    def test_outputs_valid_json(self, make_event):
        """
        Produces valid JSON output
        """
        buf = io.StringIO()
        renderer = JsonRenderer(stream = buf)
        event = make_event(event_type = "execve", pid = 42, comm = "ls")
        renderer.render(event)

        output = buf.getvalue().strip()
        parsed = json.loads(output)
        assert parsed["pid"] == 42
        assert parsed["comm"] == "ls"

    def test_one_line_per_event(self, make_event):
        """
        Each event is a single line
        """
        buf = io.StringIO()
        renderer = JsonRenderer(stream = buf)
        renderer.render(make_event(pid = 1))
        renderer.render(make_event(pid = 2))

        lines = buf.getvalue().strip().split("\n")
        assert len(lines) == 2
        assert json.loads(lines[0])["pid"] == 1
        assert json.loads(lines[1])["pid"] == 2


class TestTerminalOutput:
    """
    Tests for what the live and table renderers send to a terminal
    """
    def _show(self, renderer_type, event, width = 160):
        """
        Render one event and return the text it produces
        """
        screen = io.StringIO()
        console = Console(file = screen, width = width, force_terminal = False)
        renderer = renderer_type(console)
        renderer.render(event)
        if isinstance(renderer, TableRenderer):
            renderer.finalize()
        return screen.getvalue()

    @pytest.mark.parametrize("renderer_type", TERMINAL_RENDERERS)
    @pytest.mark.parametrize("field", ["comm", "filename"])
    def test_control_characters_are_escaped(self, make_event, renderer_type, field):
        """
        Keeps a name from moving the cursor or forging a line of its own
        """
        event = make_event(event_type = "openat", **{field: HOSTILE_NAME})

        output = self._show(renderer_type, event)

        assert ESCAPED_NAME in output
        assert output.replace("\n", "").isprintable()

    @pytest.mark.parametrize("renderer_type", TERMINAL_RENDERERS)
    @pytest.mark.parametrize("field", ["comm", "filename"])
    @pytest.mark.parametrize("name", MARKUP_NAMES)
    def test_names_are_not_read_as_markup(
        self,
        make_event,
        renderer_type,
        field,
        name,
    ):
        """
        Shows brackets and colons as they are in the name
        """
        event = make_event(event_type = "openat", **{field: name})

        assert name in self._show(renderer_type, event)

    @pytest.mark.parametrize("renderer_type", TERMINAL_RENDERERS)
    @pytest.mark.parametrize(("detail", "fields"), REQUESTED_IDS.items())
    def test_requested_ids_are_shown(self, make_event, renderer_type, detail, fields):
        """
        Names the user, group or process a call asks for, even if it is 0
        """
        assert detail in self._show(renderer_type, make_event(**fields))

    @pytest.mark.parametrize("width", [80, 40])
    def test_table_shows_every_character_of_a_path(self, make_event, width):
        """
        Folds the path into its column however narrow the terminal is
        """
        event = make_event(
            event_type = "renameat2",
            comm = "systemd-journal",
            filename = f"/srv/{LONG_NAME}",
        )
        event.detection = "Persistence via Systemd"

        output = self._show(TableRenderer, event, width)

        assert output.count("#") == len(LONG_NAME)

    def test_table_keeps_short_values_whole_at_80_columns(self, make_event):
        """
        Leaves the room to the columns that need it
        """
        event = make_event(
            event_type = "renameat2",
            pid = 4194304,
            comm = "systemd-journal",
            filename = UNIT_PATH,
        )
        event.detection = "Persistence via Systemd"

        output = self._show(TableRenderer, event, width = 80)

        assert "LOW      renameat2 4194304" in output

    def test_live_event_is_one_line_at_80_columns(self, make_event):
        """
        Lets grep find an alert that is wider than the terminal
        """
        event = make_event(event_type = "openat", filename = UNIT_PATH)
        event.detection = "Persistence via Systemd"

        output = self._show(LiveRenderer, event, width = 80)

        assert output.count("\n") == 1
        assert f"{UNIT_PATH} [Persistence via Systemd]" in output
