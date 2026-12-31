"""
ⒸAngelaMos | 2026
test_loopback.py

Tests that capture real traffic on the Linux loopback interface

What the kernel hands to a capture socket cannot be replayed: the second copy of
every loopback packet, and the count of packets it had no room for. These tests
send their own datagrams to a local port and filter for it. Opening the socket
needs root or CAP_NET_RAW, so they are skipped without it.

Tests:
  TestLoopback - every datagram is counted once
  TestKernelDrops - a datagram that is not counted is reported as dropped

Connects to:
  capture.py - imports CaptureEngine and check_capture_permissions under test
  constants.py - replaces a socket option with one that no kernel knows
  main.py - runs the capture command in a process that can be suspended
  models.py - imports CaptureConfig
"""

import json
import platform
import signal
import socket
import subprocess
import sys
import threading
import time

import pytest

from netanal.capture import CaptureEngine, check_capture_permissions
from netanal.constants import PacketSocket
from netanal.models import CaptureConfig


PORT = 48291
OTHER_PORT = 48292
UNKNOWN_OPTION = 999
HEADERS = 14 + 20 + 8
DIFFERENT_SIZES = list(range(1, 11))
SETTLE = 0.3
SHUTDOWN_TIMEOUT = 20.0

ENDLESS_TRAFFIC = """
import socket, sys
sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
while True:
    sender.sendto(b"x" * 200, ("127.0.0.1", int(sys.argv[1])))
"""

pytestmark = pytest.mark.skipif(
    platform.system() != "Linux" or not check_capture_permissions()[0],
    reason = "capturing on Linux loopback needs root or CAP_NET_RAW",
)


@pytest.fixture
def send():
    """
    Send datagrams of the given sizes to a local port that nobody reads
    """
    with (
            socket.socket(socket.AF_INET,
                          socket.SOCK_DGRAM) as receiver,
            socket.socket(socket.AF_INET,
                          socket.SOCK_DGRAM) as sender,
    ):
        receiver.bind(("127.0.0.1", PORT))

        def to_local_port(sizes, pause = 0.0):
            """
            Send one datagram of each size, with a pause after each
            """
            for size in sizes:
                sender.sendto(b"x" * size, ("127.0.0.1", PORT))
                time.sleep(pause)

        yield to_local_port


def capture(traffic, **options):
    """
    Capture on loopback while traffic is sent, and return packets and statistics
    """
    packets = []
    config = CaptureConfig(interface = "lo", bpf_filter = f"udp port {PORT}", **options)
    engine = CaptureEngine(config, on_packet = packets.append)
    engine.start()
    traffic()
    time.sleep(SETTLE)
    return packets, engine.stop()


class TestLoopback:
    """
    Tests for the copies of a packet that leave and enter the interface
    """
    def test_every_datagram_is_counted_once(self, send):
        """
        Verify ten datagrams are ten packets with their real size
        """
        packets, statistics = capture(lambda: send(DIFFERENT_SIZES, pause = 0.01))

        assert [packet.size - HEADERS for packet in packets] == DIFFERENT_SIZES
        assert statistics.total_packets == 10
        assert statistics.total_bytes == 10 * HEADERS + sum(DIFFERENT_SIZES)
        assert statistics.dropped_packets == 0

    def test_kernel_without_the_option(self, send, monkeypatch):
        """
        Verify Linux before 4.20, which cannot leave out the copies, gives the same packets
        """
        monkeypatch.setattr(PacketSocket, "IGNORE_OUTGOING", UNKNOWN_OPTION)

        packets, _ = capture(lambda: send(DIFFERENT_SIZES, pause = 0.01))

        assert [packet.size - HEADERS for packet in packets] == DIFFERENT_SIZES

    def test_packet_limit_counts_datagrams(self, send):
        """
        Verify a limit of fifty means fifty different packets
        """
        packets, statistics = capture(
            lambda: send(range(1, 81), pause = 0.002),
            packet_count = 50,
        )

        assert statistics.total_packets == 50
        assert [packet.size - HEADERS for packet in packets] == list(range(1, 51))


def knock_until_captured(process, send, size):
    """
    Send datagrams of one size until the capture prints one, and return their number
    """
    sent = []
    captured = threading.Event()

    def knock():
        """
        Send a datagram every 50 milliseconds until one was captured
        """
        while not captured.wait(0.05):
            send([size])
            sent.append(size)

    knocking = threading.Thread(target = knock, daemon = True)
    knocking.start()
    next(line for line in process.stdout if f" {HEADERS + size} bytes" in line)
    captured.set()
    knocking.join()
    time.sleep(SETTLE)
    return len(sent)


class TestKernelDrops:
    """
    Tests for the packets that never reach the program
    """
    def test_received_and_dropped_packets_add_up(self, send, tmp_path):
        """
        Verify a flood that arrives while the program is suspended is accounted for
        """
        flood = [1000] * 500
        output = tmp_path / "out.json"
        options = ["-i", "lo", "-f", f"udp port {PORT}", "-o", output, "--verbose"]
        process = subprocess.Popen(
            [sys.executable,
             "-m",
             "netanal",
             "capture",
             *options],
            stdout = subprocess.PIPE,
            text = True,
        )
        with process:
            knock_until_captured(process, send, size = 1)
            process.send_signal(signal.SIGSTOP)
            send(flood)
            process.send_signal(signal.SIGCONT)
            sent = len(flood) + knock_until_captured(process, send, size = 2)
            process.send_signal(signal.SIGINT)
            process.communicate(timeout = SHUTDOWN_TIMEOUT)

        report = json.loads(output.read_text())
        received = [p for p in report["packets"] if p["size"] > HEADERS + 1]
        dropped = report["statistics"]["dropped_packets"]
        assert dropped > 0
        assert len(received) + dropped == sent

    def test_traffic_before_the_capture_is_not_a_loss(self):
        """
        Verify what the kernel drops while the socket is opened does not count
        """
        noise = subprocess.Popen(
            [sys.executable,
             "-c",
             ENDLESS_TRAFFIC,
             str(OTHER_PORT)]
        )
        try:
            time.sleep(SETTLE)
            _, statistics = capture(lambda: None)
        finally:
            noise.kill()
            noise.wait()

        assert (statistics.total_packets, statistics.dropped_packets) == (0, 0)
