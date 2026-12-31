"""
ⒸAngelaMos | 2026
test_output.py

Tests for what is left of a value once Rich has printed it

A table that does not fit makes Rich shorten its cells, and text in square
brackets is markup to it. Neither may change an address, a number, or the name
of a file.

Tests:
  TestTopTalkers - addresses and numbers in terminals of different widths
  TestMessages - file and interface names that look like markup
  TestUnits - sizes and durations right below the next unit

Connects to:
  output.py - imports the functions under test
  models.py - imports CaptureStatistics and EndpointStats
"""

import pytest

from netanal.models import CaptureStatistics, EndpointStats
from netanal.output import (
    format_bytes,
    format_duration,
    print_error,
    print_interfaces,
    print_status,
    print_success,
    print_top_talkers,
    print_warning,
)


IPV4 = "192.168.100.121"
IPV6 = "2001:db8:85a3:abcd:1111:8a2e:370:7334"
MEGABYTE = 1024 * 1024
GIGABYTE = 1024 * MEGABYTE


@pytest.fixture
def printed(capsys, monkeypatch):
    """
    Print something in a terminal of the given width and return the text
    """
    def run(columns, show, *arguments):
        """
        Call a print function at that width and return the text of both streams
        """
        monkeypatch.setenv("COLUMNS", str(columns))
        show(*arguments)
        captured = capsys.readouterr()
        return captured.out + captured.err

    return run


def busy_endpoint(address):
    """
    Build statistics with one endpoint that has millions of packets in each direction
    """
    endpoint = EndpointStats(
        address,
        packets_sent = 1_234_567,
        packets_received = 7_654_321,
        bytes_sent = 1000 * MEGABYTE,
        bytes_received = 1000 * GIGABYTE,
    )
    return CaptureStatistics(endpoints = {address: endpoint})


class TestTopTalkers:
    """
    Tests for print_top_talkers
    """
    @pytest.mark.parametrize("columns", [50, 80, 120])
    @pytest.mark.parametrize("address", [IPV4, IPV6], ids = ["IPv4", "IPv6"])
    def test_every_value_is_complete(self, printed, address, columns):
        """
        Verify a value that does not fit continues on the next line
        """
        output = printed(columns, print_top_talkers, busy_endpoint(address))

        lines = output.splitlines()
        rows = [line.strip("│").split("│") for line in lines if line.startswith("│")]
        values = [
            "".join("".join(column).split()) for column in zip(*rows, strict = True)
        ]
        assert max(len(line) for line in lines) <= columns
        assert values == [
            address,
            "1,234,567",
            "7,654,321",
            "1000.0MB",
            "1000.0GB",
            "1001.0GB",
        ]

    def test_ipv4_address_stays_on_one_line_in_eighty_columns(self, printed):
        """
        Verify the usual width is enough to copy an address from the table
        """
        output = printed(80, print_top_talkers, busy_endpoint(IPV4))

        assert f"│ {IPV4} │" in output


class TestMessages:
    """
    Tests for names and paths in the output
    """
    @pytest.mark.parametrize(
        "show",
        [print_status,
         print_success,
         print_warning,
         print_error]
    )
    def test_path_is_printed_as_it_is(self, printed, show):
        """
        Verify brackets stay and a long path is not broken into lines
        """
        path = "/srv/[red]/" + "directory/" * 10 + "[/] traffic.pcap"

        assert path in printed(80, show, path)

    def test_interface_name(self, printed):
        """
        Verify the name in the table is the one that --interface accepts
        """
        assert "Wi-Fi [red] 2" in printed(80, print_interfaces, ["Wi-Fi [red] 2"])


class TestUnits:
    """
    Tests for format_bytes and format_duration
    """
    @pytest.mark.parametrize(
        ("size",
         "expected"),
        [
            (0,
             "0.0 B"),
            (1023,
             "1023.0 B"),
            (1023.96,
             "1.0 KB"),
            (1024,
             "1.0 KB"),
            (MEGABYTE - 1,
             "1.0 MB"),
            (1023.9 * MEGABYTE,
             "1023.9 MB"),
            (GIGABYTE - 1,
             "1.0 GB"),
            (3 * 1024**4 * GIGABYTE,
             "3145728.0 PB"),
        ],
    )
    def test_size_never_shows_a_full_next_unit(self, size, expected):
        """
        Verify 1024.0 KB is written as a megabyte
        """
        assert format_bytes(size) == expected

    @pytest.mark.parametrize(
        ("seconds",
         "expected"),
        [
            (0.0,
             "0.0s"),
            (59.94,
             "59.9s"),
            (59.96,
             "1m 0.0s"),
            (119.96,
             "2m 0.0s"),
            (3599.94,
             "59m 59.9s"),
            (3599.97,
             "1h 0m"),
            (7199.97,
             "2h 0m"),
            (90061.0,
             "25h 1m"),
        ],
    )
    def test_duration_never_shows_sixty_seconds(self, seconds, expected):
        """
        Verify sixty seconds are written as a minute, and sixty minutes as an hour
        """
        assert format_duration(seconds) == expected
