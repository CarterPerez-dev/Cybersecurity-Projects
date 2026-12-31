"""
ⒸAngelaMos | 2026
test_export.py

Tests for reading an export back, and for files that cannot be written or read

Tests:
  TestExportErrors - every function raises ExportError and names the file
  TestLoadFromJson - what was exported is what is loaded, and a known part that cannot be
    rebuilt is an error

Connects to:
  export.py - imports the functions under test
  exceptions.py - imports ExportError
  models.py - imports CaptureStatistics, ExportOptions, PacketInfo, and Protocol
  statistics.py - collects the statistics that are exported
"""

import sys

import pytest

from netanal.exceptions import ExportError
from netanal.export import (
    check_export_path,
    export_endpoints_csv,
    export_protocol_summary_csv,
    export_to_csv,
    export_to_json,
    load_from_json,
)
from netanal.models import (
    CaptureStatistics,
    ExportOptions,
    PacketInfo,
    Protocol,
)
from netanal.statistics import StatisticsCollector


PACKETS = [
    PacketInfo(
        timestamp = 1_700_000_000.25,
        src_ip = "10.0.0.1",
        dst_ip = "10.0.0.2",
        protocol = Protocol.HTTPS,
        size = 1500,
        src_port = 50000,
        dst_port = 443,
        src_mac = "02:00:00:00:00:01",
        dst_mac = "02:00:00:00:00:02",
    ),
    PacketInfo(
        timestamp = 1_700_000_004.0,
        src_ip = "2001:db8::1",
        dst_ip = "2001:db8::2",
        protocol = Protocol.OTHER,
        size = 60,
    ),
]


class TestExportErrors:
    """
    Tests for the exception behind every failed export
    """
    @pytest.mark.parametrize(
        "export",
        [
            export_to_json,
            export_to_csv,
            export_endpoints_csv,
            export_protocol_summary_csv,
        ],
    )
    def test_missing_directory(self, tmp_path, export):
        """
        Verify the message has the path and the reason
        """
        path = tmp_path / "missing" / "out"

        with pytest.raises(ExportError) as error:
            export(CaptureStatistics(), path)

        assert str(error.value) == f"Cannot write {path}: No such file or directory"

    def test_check_leaves_an_existing_file_alone(self, tmp_path):
        """
        Verify the check before a capture does not delete earlier results
        """
        path = tmp_path / "out.json"
        path.write_text("earlier results")

        check_export_path(path)

        assert path.read_text() == "earlier results"
        with pytest.raises(ExportError):
            check_export_path(tmp_path)

    @pytest.mark.skipif(sys.platform == "win32", reason = "needs symbolic links")
    def test_check_does_not_create_a_file(self, tmp_path):
        """
        Verify nothing is there after the check that was not there before
        """
        link = tmp_path / "link.json"
        link.symlink_to(tmp_path / "out.json")

        check_export_path(tmp_path / "out.json")
        check_export_path(link)

        assert list(tmp_path.iterdir()) == [link]

    @pytest.mark.parametrize("content", [None, "no JSON", "\udcff"])
    def test_unreadable_export(self, tmp_path, content):
        """
        Verify a file that is missing, not JSON, or not text is named in the error
        """
        path = tmp_path / "out.json"
        if content is not None:
            path.write_text(content, errors = "surrogateescape")

        with pytest.raises(ExportError, match = r"out\.json"):
            load_from_json(path)


class TestLoadFromJson:
    """
    Tests for load_from_json on files that export_to_json has written
    """
    @pytest.fixture
    def statistics(self):
        """
        Collect the statistics of the packets above
        """
        collector = StatisticsCollector()
        collector.start(PACKETS[0].timestamp)
        for packet in PACKETS:
            collector.record_packet(packet)
        collector.finish(PACKETS[-1].timestamp)
        return collector.get_statistics()

    @pytest.mark.parametrize("dropped", [None, 0, 5])
    def test_gives_back_what_was_exported(self, tmp_path, statistics, dropped):
        """
        Verify no part of the statistics and no packet is lost on the way
        """
        path = tmp_path / "out.json"
        statistics.dropped_packets = dropped
        export_to_json(statistics, path, PACKETS)

        assert load_from_json(path) == (statistics, PACKETS)

    def test_parts_that_were_not_exported_are_empty(self, tmp_path, statistics):
        """
        Verify an export without some of its parts can still be loaded
        """
        path = tmp_path / "out.json"
        options = ExportOptions(
            include_packets = False,
            include_endpoints = False,
            include_conversations = False,
        )
        export_to_json(statistics, path, PACKETS, options)

        loaded, packets = load_from_json(path)

        assert (loaded.endpoints, loaded.conversations, packets) == ({}, {}, [])
        assert loaded.protocol_bytes == statistics.protocol_bytes
        assert loaded.bandwidth_samples == statistics.bandwidth_samples

    def test_export_without_statistics(self, tmp_path, statistics):
        """
        Verify the packets alone are enough
        """
        path = tmp_path / "out.json"
        options = ExportOptions(include_statistics = False)
        export_to_json(statistics, path, PACKETS, options)

        assert load_from_json(path) == (None, PACKETS)

    @pytest.mark.parametrize(
        "content",
        [
            '[]',
            '{"statistics": []}',
            '{"statistics": {"protocol_bytes": {"CARRIER PIGEON": 1}}}',
            '{"statistics": {"endpoints": [{"packets_sent": 1}]}}',
            '{"packets": [{"protocol": "CARRIER PIGEON"}]}',
            '{"packets": [{"timestamp": 0.0}]}',
        ],
    )
    def test_unexpected_content_is_an_error(self, tmp_path, content):
        """
        Verify a file is refused as a whole if a known part of it cannot be rebuilt
        """
        path = tmp_path / "out.json"
        path.write_text(content)

        with pytest.raises(ExportError, match = r"out\.json"):
            load_from_json(path)
