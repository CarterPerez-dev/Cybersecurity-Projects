"""
ⒸAngelaMos | 2026
test_cli.py

Tests for what the netanal commands print and write

The commands run in the test process on small pcap files and prepared frames.
A capture without a limit gets a process of its own, where a test can send it
the same signal as a terminal or a service manager, or stop reading its output.

Tests:
  TestCapture - what a capture announces, reports, and saves
  TestCaptureFilter - the filter options and what they become
  TestAnalyze - IPv6 traffic, JSON output, and incomplete files
  TestCaptureTime - duration and bandwidth follow the timestamps in the file
  TestFileNames - brackets in a file name are not taken for markup
  TestUnusualFrames - an ARP frame without addresses stops no report, export, or capture
  TestFailures - everyday mistakes end in one line on stderr and exit code 1, impossible
    options in a usage error

Connects to:
  conftest.py - provides the netanal and replay fixtures
  main.py - replaces its permission check, the queue size of its CaptureEngine, the
    printing of packets, and the export
  replay.py - imports prepared frames, and runs as the capture subprocess
"""

import csv
import itertools
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from functools import partial
from pathlib import Path

import pytest

from scapy.layers.inet import TCP
from scapy.layers.inet6 import IPv6
from scapy.utils import wrpcap

from netanal import main as cli
from netanal.capture import CaptureEngine
from netanal.export import export_to_json, load_from_json
from tests.replay import (
    ARP_WITHOUT_ADDRESSES,
    CLIENT_TO_SERVER,
    HTTPS_FRAME,
    LINK,
    FrameSocket,
    InterfaceIsDown,
)


PROJECT_DIR = Path(__file__).parent.parent
CAPTURE_COMMAND = [sys.executable, "-m", "tests.replay", "capture"]
SHUTDOWN_TIMEOUT = 20.0
USAGE_ERROR = 2
CAPTURE_START = 1_700_000_000


def write_capture(path, seconds):
    """
    Write a pcap file with one packet of 1000 bytes at each of the given times
    """
    packets = []
    for second in seconds:
        packet = LINK / CLIENT_TO_SERVER / TCP(dport = 443) / (b"x" * 946)
        packet.time = CAPTURE_START + second
        packets.append(packet)
    wrpcap(str(path), packets)
    return path


def table_row(output, name):
    """
    Get the value next to a name in a table of two columns
    """
    return re.search(rf"│ {name} +│ +(.+?) +│", output)[1]


@contextmanager
def endless_capture(*options):
    """
    Start a capture without a limit in its own process, and wait for its first packet
    """
    process = subprocess.Popen(
        [*CAPTURE_COMMAND,
         "--verbose",
         *options],
        cwd = PROJECT_DIR,
        stdout = subprocess.PIPE,
        stderr = subprocess.PIPE,
        text = True,
    )
    with process:
        try:
            next(line for line in process.stdout if "HTTPS" in line)
            yield process
        finally:
            process.kill()


class TestCapture:
    """
    Tests for the capture command
    """
    @pytest.mark.parametrize("signum", [signal.SIGINT, signal.SIGTERM])
    def test_signal_prints_and_saves_the_results(self, tmp_path, signum):
        """
        Verify the only way to stop an open-ended capture keeps its results
        """
        output = tmp_path / "out.json"

        with endless_capture("-o", output) as process:
            process.send_signal(signum)
            printed, _ = process.communicate(timeout = SHUTDOWN_TIMEOUT)

        assert process.returncode == 0
        assert "Capture Summary" in printed
        assert json.loads(output.read_text())["statistics"]["total_packets"] > 0

    @pytest.mark.parametrize("signum", [signal.SIGINT, signal.SIGTERM])
    def test_signal_that_arrives_twice_keeps_the_results(self, tmp_path, signum):
        """
        Verify the copy that a program like uv forwards does not cut the report short
        """
        output = tmp_path / "out.json"

        with endless_capture("-o", output) as process:
            process.send_signal(signum)
            time.sleep(0.005)
            process.send_signal(signum)
            printed, _ = process.communicate(timeout = SHUTDOWN_TIMEOUT)

        assert "Results saved" in printed
        assert json.loads(output.read_text())["statistics"]["total_packets"] > 0

    def test_signal_during_the_report_keeps_the_results(
        self,
        replay,
        netanal,
        tmp_path,
        monkeypatch,
    ):
        """
        Verify a signal is no reason to leave a half-written file behind
        """
        replay([HTTPS_FRAME] * 3)
        output = tmp_path / "out.json"

        def interrupted_export(*arguments):
            """
            Send a signal right before the results are written
            """
            signal.raise_signal(signal.SIGINT)
            export_to_json(*arguments)

        monkeypatch.setattr(cli, "export_to_json", interrupted_export)

        result = netanal("capture", "-c", 3, "-o", output)

        assert result.exit_code == 0
        assert json.loads(output.read_text())["statistics"]["total_packets"] == 3

    @pytest.mark.skipif(sys.platform == "win32", reason = "needs named pipes")
    def test_results_can_go_to_a_named_pipe(self, tmp_path):
        """
        Verify a reader that waits for the results gets all of them
        """
        pipe = tmp_path / "results"
        os.mkfifo(pipe)
        received = []
        reader = threading.Thread(
            target = lambda: received.append(pipe.read_text()),
            daemon = True,
        )
        reader.start()

        with endless_capture("-o", pipe) as process:
            process.send_signal(signal.SIGINT)
            process.communicate(timeout = SHUTDOWN_TIMEOUT)
        reader.join(SHUTDOWN_TIMEOUT)

        assert process.returncode == 0
        assert json.loads(received[0])["statistics"]["total_packets"] > 0

    def test_names_the_interface_it_captures_on(self, replay, netanal):
        """
        Verify a capture without a chosen interface says which one it uses
        """
        replay([HTTPS_FRAME])

        result = netanal("capture", "-c", 1)

        interface = FrameSocket.opened_with["iface"]
        assert result.stdout.startswith(f"Starting capture on {interface}...\n")

    def test_bandwidth_over_time_is_reported(self, replay, netanal):
        """
        Verify the samples taken during a capture are shown at its end
        """
        replay(itertools.repeat(HTTPS_FRAME), interval = 0.01)

        output = netanal("capture", "-t", 1.2).stdout

        assert "Bandwidth Statistics" in output
        assert table_row(output, "Peak") != "0.0 B/s"

    def test_less_than_a_second_has_no_bandwidth_over_time(self, replay, netanal):
        """
        Verify no table claims a peak below the average in the summary
        """
        replay([HTTPS_FRAME] * 3)

        output = netanal("capture", "-c", 3).stdout

        assert "Average Bandwidth" in output
        assert "Bandwidth Statistics" not in output

    def test_ends_when_nobody_reads_the_output(self):
        """
        Verify a capture does not go on after "| head" has seen enough
        """
        with endless_capture() as process:
            process.stdout.close()
            _, errors = process.communicate(timeout = SHUTDOWN_TIMEOUT)

        assert process.returncode == 1
        assert "Traceback" not in errors

    def test_lost_packets_are_reported(self, replay, netanal, tmp_path, monkeypatch):
        """
        Verify packets lost to a slow terminal show up in both reports
        """
        replay([HTTPS_FRAME] * 400)
        monkeypatch.setattr(cli, "print_packet", lambda _: time.sleep(0.01))
        monkeypatch.setattr(
            cli,
            "CaptureEngine",
            partial(CaptureEngine,
                    queue_size = 5)
        )
        output = tmp_path / "out.json"

        result = netanal("capture", "-c", 400, "-o", output, "--verbose")

        saved = json.loads(output.read_text())["statistics"]
        assert saved["dropped_packets"] > 0
        assert saved["total_packets"] + saved["dropped_packets"] == 400
        assert f"Dropped Packets: {saved['dropped_packets']}" in result.stdout


class TestCaptureFilter:
    """
    Tests for the options that choose what is captured
    """
    @pytest.mark.parametrize(
        ("options",
         "expected"),
        [
            ([],
             None),
            (["-f",
              "tcp port 80 or udp"],
             "tcp port 80 or udp"),
            (["--protocol",
              "dns"],
             "(udp port 53 or tcp port 53)"),
            (
                ["-p",
                 "TCP",
                 "--port",
                 0,
                 "--host",
                 "2001:db8::1"],
                "(tcp) and port 0 and host 2001:db8::1"
            ),
            (
                ["--host",
                 "10.0.0.1",
                 "-f",
                 "tcp port 80 or udp"],
                "(tcp port 80 or udp) and host 10.0.0.1",
            ),
            (
                ["-p",
                 "dns",
                 "-f",
                 "vlan 5"],
                "(vlan 5) and (udp port 53 or tcp port 53)"
            ),
        ],
    )
    def test_reaches_the_socket(self, replay, netanal, options, expected):
        """
        Verify every option narrows the capture, and all of them hold at once
        """
        replay([HTTPS_FRAME])

        result = netanal("capture", "-i", "lo", "-c", 1, *options)

        assert result.exit_code == 0
        assert FrameSocket.opened_with["filter"] == expected

    @pytest.mark.parametrize(
        ("option",
         "value",
         "reason"),
        [
            ("--port",
             70000,
             "Port must be 0-65535, got 70000"),
            ("--host",
             "10.0.0.256",
             "Invalid IP address: 10.0.0.256"),
            ("--host",
             "fe80::1%eth0",
             "BPF cannot filter by IPv6 zone: fe80::1%eth0"),
            ("--protocol",
             "other",
             "BPF cannot filter by protocol OTHER"),
        ],
    )
    def test_impossible_value(self, replay, netanal, option, value, reason):
        """
        Verify a value that no packet can match is an error in the command line
        """
        replay([HTTPS_FRAME])

        result = netanal("capture", option, value)

        assert result.exit_code == USAGE_ERROR
        assert reason in result.stderr
        assert FrameSocket.opened_with is None


class TestAnalyze:
    """
    Tests for the analyze command
    """
    @pytest.fixture
    def capture_file(self, tmp_path):
        """
        Write a capture with one IPv4 and one IPv6 packet
        """
        path = tmp_path / "dual.pcap"
        ipv6 = LINK / IPv6(src = "2001:db8:a:b::1", dst = "2001:db8:ab:cd::2")
        wrpcap(str(path), [HTTPS_FRAME, ipv6 / TCP(dport = 443)])
        return path

    def test_ipv6_addresses_are_shown_as_they_are(self, netanal, capture_file):
        """
        Verify no part of an IPv6 address is taken for an emoji code
        """
        result = netanal("analyze", capture_file)

        assert "Total Packets: 2" in result.stdout
        assert "2001:db8:a:b::1" in result.stdout
        assert "2001:db8:ab:cd::2" in result.stdout

    def test_json_output_is_nothing_but_json(self, netanal, capture_file):
        """
        Verify the output can be piped into a JSON parser
        """
        report = json.loads(netanal("analyze", capture_file, "--json").stdout)

        assert report["total_packets"] == 2
        assert report["protocol_distribution"] == {"HTTPS": 2}

    def test_json_output_and_export_can_be_read_back(
        self,
        netanal,
        capture_file,
        tmp_path
    ):
        """
        Verify both hold the same statistics for a program that loads them
        """
        printed, exported = tmp_path / "printed.json", tmp_path / "exported.json"
        printed.write_text(netanal("analyze", capture_file, "--json").stdout)
        netanal("export", capture_file, "-o", exported)

        statistics, no_packets = load_from_json(printed)

        assert statistics.total_packets == 2
        assert no_packets == []
        assert load_from_json(exported)[0] == statistics

    def test_does_not_claim_to_know_what_was_dropped(self, netanal, capture_file):
        """
        Verify a pcap file, which does not record drops, is not reported as complete
        """
        report = json.loads(netanal("analyze", capture_file, "--json").stdout)

        assert report["dropped_packets"] is None
        assert "Dropped" not in netanal("analyze", capture_file).stdout

    @pytest.mark.skipif(sys.platform == "win32", reason = "needs /dev/fd")
    def test_reads_from_a_pipe(self, netanal, capture_file):
        """
        Verify the output of another program can be analyzed without a file
        """
        reader, writer = os.pipe()
        os.write(writer, capture_file.read_bytes())
        os.close(writer)

        result = netanal("analyze", f"/dev/fd/{reader}")
        os.close(reader)

        assert result.exit_code == 0
        assert "Total Packets: 2" in result.stdout

    @pytest.mark.parametrize("command", [["analyze"], ["analyze", "--json"], ["stats"]])
    def test_incomplete_file_is_reported(self, netanal, capture_file, command):
        """
        Verify a file that was cut off gives its packets and a warning
        """
        whole = netanal(*command, capture_file)
        capture_file.write_bytes(capture_file.read_bytes()[:-10])
        cut = netanal(*command, capture_file)

        assert cut.exit_code == 0
        assert "Warning" not in whole.stderr
        assert "Warning" not in cut.stdout
        assert "is cut off or damaged after packet 2. " in " ".join(cut.stderr.split())

    @pytest.mark.skipif(sys.platform == "win32", reason = "needs /dev/fd")
    def test_incomplete_pipe_is_reported(self, netanal, capture_file):
        """
        Verify a capture that another program cut off is not taken for all of it
        """
        reader, writer = os.pipe()
        os.write(writer, capture_file.read_bytes()[:-10])
        os.close(writer)

        result = netanal("analyze", f"/dev/fd/{reader}")
        os.close(reader)

        assert "Total Packets: 2" in result.stdout
        assert "is cut off or damaged" in result.stderr


class TestCaptureTime:
    """
    Tests for the time a pcap file covers
    """
    @pytest.fixture
    def minute(self, tmp_path):
        """
        Write a minute of steady traffic, 10,000 bytes per second
        """
        return write_capture(tmp_path / "minute.pcap", [i / 10 for i in range(600)])

    def test_export_has_the_times_of_the_capture(self, netanal, minute, tmp_path):
        """
        Verify start, end, duration, and average come from the packets
        """
        output = tmp_path / "out.json"
        netanal("export", minute, "-o", output)

        statistics = json.loads(output.read_text())["statistics"]
        assert statistics["start_time"] == CAPTURE_START
        assert statistics["end_time"] == pytest.approx(CAPTURE_START + 59.9)
        assert statistics["duration_seconds"] == pytest.approx(59.9)
        assert statistics["average_bandwidth"] == pytest.approx(600_000 / 59.9)
        assert len(statistics["bandwidth_samples"]) == 60

    def test_bandwidth_table(self, netanal, minute):
        """
        Verify steady traffic has the same peak, minimum, and average
        """
        output = netanal("stats", minute, "--bandwidth").stdout

        assert "Duration: 59.9s" in output
        assert "Average Bandwidth: 9.8 KB/s" in output
        assert table_row(output, "Peak") == "9.8 KB/s"
        assert table_row(output, "Minimum") == "9.8 KB/s"
        assert table_row(output, "Average") == "9.8 KB/s"
        assert table_row(output, "Samples") == "60"

    def test_last_second_does_not_look_quiet_because_it_was_cut_short(
        self,
        netanal,
        tmp_path
    ):
        """
        Verify steady traffic that ends early in a second has no false minimum
        """
        steady = write_capture(tmp_path / "steady.pcap", [i / 10 for i in range(502)])

        output = netanal("stats", steady, "--bandwidth").stdout

        assert table_row(output, "Peak") == "9.8 KB/s"
        assert table_row(output, "Minimum") == "9.8 KB/s"

    def test_last_second_can_be_the_busiest(self, netanal, tmp_path):
        """
        Verify a burst is reported even if the capture ends right after it
        """
        burst = write_capture(tmp_path / "burst.pcap", [0.0, 1.0, 2.0] + [3.1] * 100)

        output = netanal("stats", burst, "--bandwidth").stdout

        assert table_row(output, "Peak") == "97.7 KB/s"
        assert table_row(output, "Minimum") == "1000.0 B/s"

    def test_average_of_a_burst_covers_the_silence(self, netanal, tmp_path):
        """
        Verify the table and the summary agree on the average
        """
        burst = write_capture(tmp_path / "burst.pcap", [0.0] * 100 + [50.0])

        output = netanal("stats", burst, "--bandwidth").stdout

        assert "Average Bandwidth: 2.0 KB/s" in output
        assert table_row(output, "Average") == "2.0 KB/s"
        assert table_row(output, "Peak") == "97.7 KB/s"
        assert table_row(output, "Minimum") == "0.0 B/s"

    def test_packets_out_of_order_do_not_make_a_peak(self, netanal, tmp_path):
        """
        Verify a merged file gives the same samples as a sorted one
        """
        seconds = [i / 10 for i in range(600)]
        merged = write_capture(
            tmp_path / "merged.pcap",
            seconds[300 :] + seconds[: 300]
        )

        output = netanal("stats", merged, "--bandwidth").stdout

        assert "Duration: 59.9s" in output
        assert table_row(output, "Peak") == "9.8 KB/s"

    def test_all_four_charts_are_written(self, netanal, minute, tmp_path):
        """
        Verify the bandwidth chart is not left out
        """
        charts = tmp_path / "charts"
        netanal("chart", minute, "--type", "all", "-d", charts)

        assert sorted(path.name for path in charts.iterdir()) == [
            "capture_bandwidth.png",
            "capture_protocol_bar.png",
            "capture_protocol_pie.png",
            "capture_top_talkers.png",
        ]


class TestFileNames:
    """
    Tests for names that Rich would read as console markup
    """
    @pytest.mark.parametrize(
        ("command",
         "target",
         "announced"),
        [
            (["analyze"],
             None,
             "Analyzing {source}..."),
            (["export"],
             "[red] out.json",
             "Exported to {target}"),
            (["chart",
              "-t",
              "protocols"],
             "[red] out.png",
             "Generated {target}"),
            (["capture",
              "-c",
              "1"],
             "[red] out.json",
             "Results saved to {target}"),
        ],
        ids = lambda value: value[0] if isinstance(value, list) else "",
    )
    def test_are_shown_as_they_are(
        self,
        replay,
        netanal,
        tmp_path,
        command,
        target,
        announced,
    ):
        """
        Verify the output names the file that was really read or written
        """
        replay([HTTPS_FRAME])
        source = write_capture(tmp_path / "[bold] in.pcap", [0])
        paths = {"source": source, "target": tmp_path / str(target)}
        name, *options = command
        arguments = [] if name == "capture" else [source]
        if target:
            arguments += ["-o", paths["target"]]

        result = netanal(name, *arguments, *options)

        assert result.exit_code == 0
        assert announced.format(**paths) in result.stdout


class TestUnusualFrames:
    """
    Tests with an ARP frame that declares addresses of length zero
    """
    frames = [HTTPS_FRAME] * 5 + [ARP_WITHOUT_ADDRESSES] + [HTTPS_FRAME] * 4

    @pytest.fixture
    def capture_file(self, tmp_path):
        """
        Write the ARP frame between ordinary packets
        """
        path = tmp_path / "arp.pcap"
        wrpcap(str(path), self.frames)
        return path

    @pytest.mark.parametrize("command", [["analyze"], ["stats", "--endpoints"]])
    def test_reports(self, netanal, capture_file, command):
        """
        Verify the tables are printed and the frame is counted as ARP
        """
        result = netanal(*command, capture_file)

        assert result.exit_code == 0
        assert "Total Packets: 10" in result.stdout
        assert "0.0.0.0" in result.stdout

    def test_exports(self, netanal, capture_file, tmp_path):
        """
        Verify both export formats are complete and readable
        """
        as_json, as_csv = tmp_path / "out.json", tmp_path / "out.csv"
        netanal("export", capture_file, "-o", as_json)
        netanal("export", capture_file, "-o", as_csv, "-f", "csv")

        with as_csv.open(newline = "") as file:
            rows = list(csv.DictReader(file))
        packets = json.loads(as_json.read_text())["packets"]
        for exported in (rows, packets):
            assert len(exported) == 10
            assert exported[5]["protocol"] == "ARP"
            assert exported[5]["src_ip"] == "0.0.0.0"

    @pytest.mark.parametrize("options", [[], ["--verbose"]])
    def test_live_capture(self, replay, netanal, tmp_path, options):
        """
        Verify one frame from the network cannot end a capture or its report
        """
        replay(self.frames)
        output = tmp_path / "out.json"

        result = netanal("capture", "-c", 10, "-o", output, *options)

        assert result.exit_code == 0
        assert json.loads(output.read_text())["statistics"]["total_packets"] == 10


class TestFailures:
    """
    Tests for mistakes that are no reason for a traceback
    """
    @pytest.fixture
    def fails(self, netanal):
        """
        Run a command that has to fail with a single line on stderr
        """
        def run(*arguments):
            """
            Run the command, check how it failed, and return its result
            """
            result = netanal(*arguments)
            assert isinstance(result.exception, SystemExit), result.exception
            assert result.exit_code == 1
            assert result.stderr.startswith("Error: ")
            assert result.stderr.count("\n") == 1
            return result

        return run

    @pytest.fixture
    def capture_file(self, tmp_path):
        """
        Write a small valid capture
        """
        return write_capture(tmp_path / "traffic.pcap", [0, 1])

    @pytest.mark.parametrize(
        "content",
        [
            None,
            b"",
            b"hello\n",
            b"\xd4\xc3\xb2\xa1\x02\x00",
            b"\x1f\x8b\x08\x00" + b"\xff" * 60,
        ],
        ids = ["missing",
               "empty",
               "text",
               "cut inside the header",
               "damaged gzip"],
    )
    def test_file_that_is_not_a_capture(self, fails, tmp_path, content):
        """
        Verify the file is named and nothing goes to stdout
        """
        path = tmp_path / "[red] traffic.pcap"
        if content is not None:
            path.write_bytes(content)

        result = fails("analyze", path, "--json")

        assert str(path) in result.stderr
        assert result.stdout == ""

    def test_directory_instead_of_a_file(self, fails, tmp_path):
        """
        Verify a directory is reported like any other unreadable path
        """
        assert "Is a directory" in fails("stats", tmp_path).stderr

    @pytest.mark.parametrize("format_type", ["json", "csv"])
    def test_export_keeps_input(self, fails, capture_file, format_type):
        """
        A repeated path must not replace the capture with a report
        """
        original = capture_file.read_bytes()
        result = fails("export", capture_file, "-f", format_type, "-o", capture_file)
        assert "input" in result.stderr
        assert capture_file.read_bytes() == original

    def test_chart_without_extension_keeps_input(self, fails, capture_file, tmp_path):
        """
        Matplotlib adds the configured extension before opening the file
        """
        original = capture_file.read_bytes()
        (tmp_path / "figure.png").symlink_to(capture_file)
        fails("chart", capture_file, "-t", "protocols", "-o", tmp_path / "figure")
        assert capture_file.read_bytes() == original

    @pytest.mark.parametrize("all_charts", [False, True])
    def test_chart_keeps_input(self, fails, capture_file, tmp_path, all_charts):
        """
        A chart path can name the input through a second directory entry
        """
        original = capture_file.read_bytes()
        target = tmp_path / "capture_protocol_bar.png"
        target.hardlink_to(capture_file)
        options = ["-d", tmp_path] if all_charts else ["-t", "protocols", "-o", target]
        result = fails("chart", capture_file, *options)
        assert "input" in result.stderr
        assert capture_file.read_bytes() == original
        assert not (tmp_path / "capture_protocol_pie.png").exists()

    @pytest.mark.parametrize(
        ("command",
         "target"),
        [
            (["export"],
             "missing/out.json"),
            (["export",
              "-f",
              "csv"],
             "missing/out.csv"),
            (["chart",
              "-t",
              "protocols"],
             "missing/out.png"),
            (["chart",
              "-t",
              "protocols"],
             "out.docx"),
        ],
    )
    def test_output_that_cannot_be_written(
        self,
        fails,
        capture_file,
        tmp_path,
        command,
        target,
    ):
        """
        Verify a wrong output path is named in the error
        """
        name, *options = command
        output = tmp_path / target

        assert str(output) in fails(name, capture_file, *options, "-o", output).stderr

    def test_chart_directory_is_a_file(self, fails, capture_file):
        """
        Verify a file in the place of the chart directory is named in the error
        """
        result = fails("chart", capture_file, "-d", capture_file)

        assert str(capture_file) in result.stderr

    @pytest.mark.parametrize("target", ["missing/out.json", "."])
    def test_capture_checks_the_output_first(self, replay, fails, tmp_path, target):
        """
        Verify a wrong path does not cost the user a whole capture
        """
        replay([HTTPS_FRAME])

        result = fails("capture", "-c", 1, "-o", tmp_path / target)

        assert str(tmp_path / target) in result.stderr
        assert FrameSocket.opened_with is None

    def test_capture_keeps_the_output_until_it_has_results(
        self,
        replay,
        fails,
        tmp_path
    ):
        """
        Verify a capture that cannot start leaves an earlier export alone
        """
        replay([HTTPS_FRAME])
        output = tmp_path / "out.json"
        output.write_text("earlier results")

        fails("capture", "-i", "nosuchif0", "-o", output)
        assert output.read_text() == "earlier results"

        fails("capture", "-i", "lo", "-f", "nonsense in brackets [x]", "-o", output)
        assert output.read_text() == "earlier results"

    def test_capture_that_cannot_start_leaves_no_file(self, replay, fails, tmp_path):
        """
        Verify there is no empty file that looks like the result of a capture
        """
        replay([], source = InterfaceIsDown)

        result = fails("capture", "-i", "lo", "-o", tmp_path / "out.json")

        assert "Network is down" in result.stderr
        assert list(tmp_path.iterdir()) == []

    @pytest.mark.parametrize(
        ("options",
         "reason"),
        [
            (["-i",
              "nosuchif0"],
             "nosuchif0"),
            (["-f",
              "tcp[tcpflags] & (tcp-syn != 0"],
             "tcp[tcpflags] & (tcp-syn != 0"),
        ],
    )
    def test_capture_that_cannot_start(self, replay, fails, options, reason):
        """
        Verify the error repeats what the user typed
        """
        replay([HTTPS_FRAME])

        result = fails("capture", "-c", 1, *options)

        assert reason in result.stderr
        assert result.stdout == ""

    @pytest.mark.parametrize("options", [[], ["-t", "protocols"], ["-t", "bandwidth"]])
    def test_chart_of_nothing(self, fails, tmp_path, monkeypatch, options):
        """
        Verify a capture without packets gives an error, and no file or empty chart
        """
        monkeypatch.chdir(tmp_path)
        empty = write_capture(tmp_path / "empty.pcap", [0])
        empty.write_bytes(empty.read_bytes()[: 24])

        result = fails("chart", empty, *options)

        assert "empty.pcap holds no packets" in result.stderr
        assert list(tmp_path.iterdir()) == [empty]

    @pytest.mark.parametrize(
        ("options",
         "misplaced"),
        [
            (["-o",
              "wanted.png"],
             "--output"),
            (["-t",
              "all",
              "-o",
              "wanted.png"],
             "--output"),
            (["-t",
              "protocols",
              "-d",
              "wanted"],
             "--output-dir"),
        ],
    )
    def test_chart_option_that_does_not_fit_the_type(
        self,
        netanal,
        capture_file,
        tmp_path,
        monkeypatch,
        options,
        misplaced,
    ):
        """
        Verify it is a usage error, and that nothing is written somewhere else
        """
        monkeypatch.chdir(tmp_path)

        result = netanal("chart", capture_file, *options)

        assert result.exit_code == USAGE_ERROR
        assert f"Invalid value for {misplaced}: " in " ".join(result.stderr.split())
        assert list(tmp_path.iterdir()) == [capture_file]

    def test_capture_without_permission(self, fails, monkeypatch):
        """
        Verify a missing capability is explained
        """
        monkeypatch.setattr(
            cli,
            "check_capture_permissions",
            lambda: (False, "Requires root or CAP_NET_RAW capability"),
        )

        assert "CAP_NET_RAW" in fails("capture").stderr

    @pytest.mark.parametrize(
        ("option",
         "value"),
        [
            ("--count",
             -5),
            ("--count",
             0),
            ("--timeout",
             -1),
            ("--timeout",
             0),
        ],
    )
    def test_impossible_capture_limit(self, replay, netanal, option, value):
        """
        Verify a limit of zero or less is an error in the command line
        """
        replay([HTTPS_FRAME])

        result = netanal("capture", "-i", "nosuchif0", option, value)

        assert result.exit_code == USAGE_ERROR
        assert option in result.stderr

    def test_fewer_than_one_top_talker(self, netanal, capture_file):
        """
        Verify a negative number of rows is not taken for a slice from the end
        """
        result = netanal("analyze", capture_file, "--top-talkers", -5)

        assert result.exit_code == USAGE_ERROR
        assert "--top-talkers" in result.stderr
