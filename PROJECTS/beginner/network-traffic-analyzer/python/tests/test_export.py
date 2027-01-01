"""
ⒸAngelaMos | 2026
test_export.py

Tests for reading an export back, and for files that cannot be written or read

Tests:
  TestExportErrors - every function raises ExportError and names the file
  TestLoadFromJson - what was exported is what is loaded, and everything else is an error

Connects to:
  export.py - imports the functions under test
  exceptions.py - imports ExportError
  models.py - imports CaptureStatistics, ExportOptions, PacketInfo, and Protocol
  statistics.py - collects the statistics that are exported
"""

import json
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
    statistics_to_dict,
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
        ("export",
         "data"),
        [
            (export_to_json,
             CaptureStatistics()),
            (export_to_csv,
             []),
            (export_endpoints_csv,
             CaptureStatistics()),
            (export_protocol_summary_csv,
             CaptureStatistics()),
        ],
    )
    def test_missing_directory(self, tmp_path, export, data):
        """
        Verify the message has the path and the reason
        """
        path = tmp_path / "missing" / "out"

        with pytest.raises(ExportError) as error:
            export(data, path)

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

    @pytest.mark.parametrize(
        "content",
        [None,
         "no JSON",
         "\udcff",
         "[" * 1_000_000],
        ids = ["missing",
               "not JSON",
               "not text",
               "nested without end"],
    )
    def test_unreadable_export(self, tmp_path, content):
        """
        Verify a file that cannot be parsed is named in the error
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

    @pytest.mark.parametrize("packets", [PACKETS, []], ids = ["some", "none"])
    def test_export_without_statistics(self, tmp_path, statistics, packets):
        """
        Verify the packets alone are enough, even if there were none
        """
        path = tmp_path / "out.json"
        options = ExportOptions(
            include_statistics = False,
            include_endpoints = False,
            include_conversations = False,
        )
        export_to_json(statistics, path, packets, options)

        assert load_from_json(path) == (None, packets)

    @pytest.mark.parametrize(
        ("option",
         "part"),
        [
            ("include_endpoints",
             "endpoints"),
            ("include_conversations",
             "conversations"),
        ],
    )
    def test_every_part_can_be_exported_alone(self, tmp_path, statistics, option, part):
        """
        Verify an option does what it says without the others
        """
        path = tmp_path / "out.json"
        nothing = dict.fromkeys(
            (
                "include_packets",
                "include_statistics",
                "include_endpoints",
                "include_conversations",
            ),
            False,
        )
        options = ExportOptions(**{**nothing, option: True})
        export_to_json(statistics, path, PACKETS, options)

        loaded, packets = load_from_json(path)

        assert list(json.loads(path.read_text())["statistics"]) == [part]
        assert getattr(loaded, part) == getattr(statistics, part)
        assert (loaded.total_packets, packets) == (0, [])

    @pytest.mark.parametrize(
        "pretty_print",
        [True,
         False],
        ids = ["indented",
               "compact"]
    )
    def test_only_an_indented_export_has_more_than_one_line(
        self,
        tmp_path,
        statistics,
        pretty_print
    ):
        """
        Verify pretty_print decides how the file looks and not what is in it
        """
        path = tmp_path / "out.json"
        options = ExportOptions(pretty_print = pretty_print)
        export_to_json(statistics, path, PACKETS, options)

        assert (len(path.read_text().splitlines()) > 1) == pretty_print
        assert load_from_json(path) == (statistics, PACKETS)

    def test_export_of_version_0_1(self, tmp_path, statistics):
        """
        Verify an export from before drops were counted can still be loaded
        """
        path = tmp_path / "out.json"
        old = statistics_to_dict(statistics)
        del old["dropped_packets"]
        path.write_text(json.dumps({"statistics": old}))

        assert load_from_json(path) == (statistics, [])

    @pytest.mark.parametrize(
        "content",
        [
            "[]",
            "{}",
            '{"name": "left-pad"}',
            '{"statistics": []}',
            '{"statistics": {}}',
            '{"statistics": null}',
            '{"statistics": {"total_packets": 5}}',
            '{"statistics": {"endpoints": [{"packets_sent": 1}]}}',
            '{"packets": [{"protocol": "CARRIER PIGEON"}]}',
            '{"packets": [{"timestamp": 0.0}]}',
            '{"packets": {}}',
            '{"packets": ""}',
            '{"statistics": {"endpoints": {}}}',
            '{"statistics": {"conversations": ""}}',
            '{"packets": [], "more": 1}',
        ],
    )
    def test_file_of_something_else_is_an_error(self, tmp_path, content):
        """
        Verify a file is refused as a whole if it is not what an export looks like
        """
        path = tmp_path / "out.json"
        path.write_text(content)

        with pytest.raises(ExportError, match = r"out\.json: not a netanal export"):
            load_from_json(path)

    @pytest.mark.parametrize(
        ("place",
         "change"),
        [
            ([],
             {
                 "endpoint": []
             }),
            ([],
             {
                 "total_packets": "many"
             }),
            ([],
             {
                 "total_packets": True
             }),
            ([],
             {
                 "total_packets": 1.5
             }),
            ([],
             {
                 "start_time": None
             }),
            ([],
             {
                 "duration_seconds": "long"
             }),
            (["endpoints",
              0],
             {
                 "total_bytes": "many"
             }),
            (["protocol_bytes"],
             {
                 "CARRIER PIGEON": 1
             }),
            (["protocol_bytes"],
             {
                 "TCP": "many"
             }),
            (["endpoints",
              0],
             {
                 "ip_address": 1
             }),
            (["conversations",
              0],
             {
                 "packets": None
             }),
            (["bandwidth_samples",
              0],
             {
                 "bytes_per_second": "fast"
             }),
        ],
    )
    def test_one_wrong_value_is_an_error(self, tmp_path, statistics, place, change):
        """
        Verify an unknown name or a wrong type anywhere is noticed
        """
        path = tmp_path / "out.json"
        content = statistics_to_dict(statistics)
        path.write_text(json.dumps(content))
        assert load_from_json(path) == (statistics, [])

        part = content
        for step in place:
            part = part[step]
        part.update(change)
        path.write_text(json.dumps(content))

        with pytest.raises(ExportError, match = "not a netanal export"):
            load_from_json(path)

    @pytest.mark.parametrize(
        ("part",
         "name"),
        [
            ("endpoints",
             "bytes_received"),
            ("endpoints",
             "total_bytes"),
            ("conversations",
             "packets"),
            ("bandwidth_samples",
             "timestamp"),
        ],
    )
    def test_entry_without_one_of_its_fields_is_an_error(
        self,
        tmp_path,
        statistics,
        part,
        name,
    ):
        """
        Verify a count that is missing does not become a zero
        """
        path = tmp_path / "out.json"
        content = statistics_to_dict(statistics)
        del content[part][0][name]
        path.write_text(json.dumps(content))

        with pytest.raises(ExportError, match = "not a netanal export"):
            load_from_json(path)
