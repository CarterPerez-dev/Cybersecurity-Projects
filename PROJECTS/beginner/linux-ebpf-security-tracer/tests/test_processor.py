"""
©AngelaMos | 2026
test_processor.py

Tests how records are parsed, enriched and filtered

The records are RawEvent structures as the probes would write them. For names
that the kernel shortens and parents that exit, the tests use real processes.

Tests:
  _decode_comm(), _decode_filename(), _ipv4_to_str() - Single fields
  parse_raw_event() - Spellings of one path, mount sources, address families
  enrich_event() - A parent that exits during the lookup
  should_include() - Every filter of the command line

Connects to:
  processor.py - everything under test
  config.py - EventType
  conftest.py - make_event and rename_process
"""
from __future__ import annotations

import ctypes
import socket
import subprocess
from pathlib import Path

import pytest

from src.config import EventType
from src.processor import (
    RawEvent,
    _decode_comm,
    _decode_filename,
    _ipv4_to_str,
    enrich_event,
    parse_raw_event,
    should_include,
)


SPELLINGS = {
    b"/etc/shadow": "/etc/shadow",
    b"//etc/shadow": "/etc/shadow",
    b"/etc/./shadow": "/etc/shadow",
    b"/tmp/../etc//shadow": "/etc/shadow",
    b"/home/user/.gnupg/": "/home/user/.gnupg/",
    b"/": "/",
    b"": "",
}

LONG_NAMES = ("systemd-journald", "überwachungsdienst", "журналирование")


class TestDecodeComm:
    """
    Tests for comm field decoding
    """
    def test_normal_string(self):
        """
        Decodes a normal null-terminated comm
        """
        raw = b"bash\x00\x00\x00\x00"
        assert _decode_comm(raw) == "bash"

    def test_full_length(self):
        """
        Handles comm at max length without null
        """
        raw = b"long_process_nm"
        assert _decode_comm(raw) == "long_process_nm"

    def test_empty(self):
        """
        Handles empty comm
        """
        raw = b"\x00" * 16
        assert _decode_comm(raw) == ""


class TestDecodeFilename:
    """
    Tests for filename field decoding
    """
    def test_normal_path(self):
        """
        Decodes a normal filepath
        """
        raw = b"/usr/bin/ls\x00"
        assert _decode_filename(raw) == "/usr/bin/ls"

    def test_empty(self):
        """
        Handles empty filename
        """
        raw = b"\x00" * 256
        assert _decode_filename(raw) == ""


class TestIpv4ToStr:
    """
    Tests for IPv4 address conversion
    """
    def test_localhost(self):
        """
        Converts 127.0.0.1 in network byte order
        """
        assert _ipv4_to_str(0x0100007F) == "127.0.0.1"

    def test_ten_network(self):
        """
        Converts 10.0.0.1 in network byte order
        """
        assert _ipv4_to_str(0x0100000A) == "10.0.0.1"

    def test_zero(self):
        """
        Converts the wildcard address
        """
        assert _ipv4_to_str(0) == "0.0.0.0"


class TestParseRawEvent:
    """
    Tests for converting ring buffer records
    """
    def _parse(self, **fields):
        """
        Parse one record laid out as the probes write it
        """
        raw = RawEvent(**fields)
        return parse_raw_event(None, ctypes.addressof(raw), ctypes.sizeof(raw))

    @pytest.mark.parametrize(("given", "filename"), SPELLINGS.items())
    def test_spellings_of_one_path_are_equal(self, given, filename):
        """
        Reports a path the way the detection rules write it
        """
        event = self._parse(event_type = EventType.OPENAT, filename = given)
        assert event.filename == filename

    def test_mount_source_is_kept_verbatim(self):
        """
        Leaves names that are not local paths alone
        """
        event = self._parse(
            event_type = EventType.MOUNT,
            filename = b"//server/share",
        )
        assert event.filename == "//server/share"

    def test_wildcard_address_is_an_address(self):
        """
        Keeps 0.0.0.0 when an IPv4 socket really uses it
        """
        event = self._parse(
            event_type = EventType.BIND,
            protocol = socket.AF_INET,
            port = 4444,
        )
        assert (event.addr_v4, event.port) == ("0.0.0.0", 4444)

    @pytest.mark.parametrize("family", [socket.AF_UNIX, socket.AF_INET6])
    def test_other_families_have_no_ipv4_address(self, family):
        """
        Reports no IPv4 address for sockets that have none
        """
        event = self._parse(event_type = EventType.CONNECT, protocol = family)
        assert event.addr_v4 == ""


class TestEnrichEvent:
    """
    Tests for adding what /proc knows about the parent
    """
    def test_parent_that_exits_during_the_lookup(self, make_event, monkeypatch):
        """
        Leaves the parent out if it is gone between the open and the read
        """
        parent = subprocess.Popen(["sleep", "60"])
        open_path = Path.open

        def open_then_exit(path, *args, **kwargs):
            file = open_path(path, *args, **kwargs)
            parent.kill()
            parent.wait()
            return file

        monkeypatch.setattr(Path, "open", open_then_exit)

        event = enrich_event(make_event(ppid = parent.pid))

        assert "parent_comm" not in event.extra


class TestShouldInclude:
    """
    Tests for event filtering logic
    """
    def test_passes_all_defaults(self, make_event):
        """
        Event passes with default filters
        """
        event = make_event()
        assert should_include(event, "LOW", None, None, "all", False)

    def test_severity_filter(self, make_event):
        """
        Filters events below minimum severity
        """
        event = make_event(severity = "LOW")
        assert not should_include(event, "MEDIUM", None, None, "all", False)

    def test_severity_passes(self, make_event):
        """
        Passes events at or above minimum severity
        """
        event = make_event(severity = "HIGH")
        assert should_include(event, "MEDIUM", None, None, "all", False)

    def test_pid_filter_match(self, make_event):
        """
        Passes when PID matches filter
        """
        event = make_event(pid = 1234)
        assert should_include(event, "LOW", 1234, None, "all", False)

    def test_pid_filter_mismatch(self, make_event):
        """
        Filters when PID does not match
        """
        event = make_event(pid = 1234)
        assert not should_include(event, "LOW", 5678, None, "all", False)

    def test_comm_filter_match(self, make_event):
        """
        Passes when comm matches filter
        """
        event = make_event(comm = "bash")
        assert should_include(event, "LOW", None, "bash", "all", False)

    def test_comm_filter_mismatch(self, make_event):
        """
        Filters when comm does not match
        """
        event = make_event(comm = "bash")
        assert not should_include(event, "LOW", None, "python", "all", False)

    @pytest.mark.parametrize("name", LONG_NAMES)
    def test_comm_filter_accepts_the_whole_name(
        self,
        make_event,
        rename_process,
        name,
    ):
        """
        Finds a process by its full name although the kernel shortens it
        """
        rename_process(name.encode())
        shortened = Path("/proc/self/comm").read_bytes().removesuffix(b"\n")
        event = make_event(comm = _decode_comm(shortened))

        assert event.comm != name
        assert should_include(event, "LOW", None, name, "all", False)

    def test_type_filter(self, make_event):
        """
        Filters events outside requested category
        """
        event = make_event(category = "process")
        assert not should_include(event, "LOW", None, None, "network", False)

    def test_detections_only_with_detection(self, make_event):
        """
        Passes events with detections in detections mode
        """
        event = make_event()
        event.detection = "Test Detection"
        assert should_include(event, "LOW", None, None, "all", True)

    def test_detections_only_without_detection(self, make_event):
        """
        Filters events without detections in detections mode
        """
        event = make_event()
        assert not should_include(event, "LOW", None, None, "all", True)
