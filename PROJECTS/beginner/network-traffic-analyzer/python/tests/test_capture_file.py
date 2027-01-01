"""
ⒸAngelaMos | 2026
test_capture_file.py

Tests for noticing that the end of a capture is missing

Every capture is read twice, from a file and through a pipe, and both have to give
the same packets and the same answer.

Tests:
  TestWholeCaptures - every format and byte order, compressed or not, is complete
  TestMissingEnd - a cut anywhere inside a record, plain or compressed, is noticed
  TestDamage - so is whatever makes Scapy stop before the end of the file

Connects to:
  capture_file.py - the class under test, used through analyze_pcap_file
  analyzer.py - imports analyze_pcap_file
  exceptions.py - imports AnalysisError
  replay.py - imports LINK
"""

import gzip
import io
import os
import struct
import sys
import threading
from hashlib import shake_256
from pathlib import Path

import pytest

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, UDP
from scapy.utils import PcapWriter, wrpcap, wrpcapng

from netanal.analyzer import analyze_pcap_file
from netanal.exceptions import AnalysisError
from tests.replay import LINK


QUERY = UDP(sport = 40000, dport = 53) / DNS(qd = DNSQR(qname = "example.com"))
PACKET = LINK / IP(src = "10.0.0.1", dst = "10.0.0.2") / QUERY
PACKET_SIZE = len(bytes(PACKET))
PCAP_FILE_HEADER = 24
PCAP_RECORD_HEADER = 16
PCAPNG_FIELDS = {0x0A0D0D0A: "IHHq", 1: "HHI", 6: "IIIII"}


def write_pcap(path, **options):
    """
    Write three packets to a pcap file
    """
    with PcapWriter(str(path), **options) as writer:
        writer.write([PACKET] * 3)


def turn_around(capture):
    """
    Turn a pcapng capture into what a machine with the other byte order writes
    """
    turned = b""
    while capture:
        kind, length = struct.unpack_from("<II", capture)
        fields = "II" + PCAPNG_FIELDS[kind]
        numbers = struct.unpack_from("<" + fields, capture)
        data = capture[struct.calcsize("<" + fields): length - 4]
        turned += struct.pack(">" + fields, *numbers) + data + struct.pack(">I", length)
        capture = capture[length :]
    return turned


@pytest.fixture(
    params = [
        "pcap",
        "pcap, big-endian",
        "pcap, nanoseconds",
        "pcapng",
        "pcapng, big-endian",
    ]
)
def capture(request, tmp_path):
    """
    Write a small capture in each format and return its bytes
    """
    path = tmp_path / "whole"
    if request.param.startswith("pcapng"):
        wrpcapng(str(path), [PACKET] * 3)
    else:
        write_pcap(
            path,
            endianness = ">" if "big" in request.param else "<",
            nano = "nano" in request.param,
        )
    content = path.read_bytes()
    return turn_around(content) if request.param == "pcapng, big-endian" else content


@pytest.fixture
def read(tmp_path):
    """
    Read a capture from a file and through a pipe, and compare the two results
    """
    def through_a_pipe(content, piece):
        """
        Read a capture while another thread writes it piece by piece
        """
        reader, writer = os.pipe()

        def write():
            """
            Write the capture, and close the pipe behind it
            """
            with os.fdopen(writer, "wb", buffering = 0) as pipe:
                for start in range(0, len(content), piece):
                    pipe.write(content[start : start + piece])

        writing = threading.Thread(target = write)
        writing.start()
        try:
            return analyze_pcap_file(f"/dev/fd/{reader}")
        finally:
            writing.join()
            os.close(reader)

    def run(content):
        """
        Return the packets of a capture and whether they are all
        """
        path = tmp_path / "capture"
        path.write_bytes(content)
        result = analyze_pcap_file(str(path))
        if sys.platform != "win32":
            assert through_a_pipe(content, piece = 7) == result
            assert through_a_pipe(content, piece = len(content)) == result
        return result

    return run


class TestWholeCaptures:
    """
    Tests for captures with nothing missing
    """
    def test_every_format_is_complete(self, capture, read):
        """
        Verify a whole capture has its packets and is not reported, compressed or not
        """
        packets, is_complete = read(capture)

        assert (len(packets), is_complete) == (3, True)
        assert read(gzip.compress(capture)) == (packets, True)

    def test_capture_without_packets(self, read, tmp_path):
        """
        Verify a capture in which nothing arrived is complete
        """
        path = tmp_path / "some"
        write_pcap(path)

        assert read(path.read_bytes()[: PCAP_FILE_HEADER]) == ([], True)

    def test_sections_can_change_the_byte_order(self, tmp_path, read):
        """
        Verify pcapng files from two machines can be one file
        """
        path = tmp_path / "section"
        wrpcapng(str(path), [PACKET] * 3)
        section = path.read_bytes()

        packets, is_complete = read(section + turn_around(section) + section)

        assert (len(packets), is_complete) == (9, True)


class TestMissingEnd:
    """
    Tests for captures that were killed or copied in part
    """
    def test_cut_anywhere_in_the_last_record(self, capture, read):
        """
        Verify every single position inside the last record is noticed
        """
        for missing in range(1, PCAP_RECORD_HEADER + PACKET_SIZE):
            packets, is_complete = read(capture[:-missing])

            assert not is_complete, missing
            assert len(packets) in (2, 3), missing

    def test_compressed_capture_cut_short(self, capture, read):
        """
        Verify a cut in the compressed data is noticed, even behind the last packet
        """
        packed = gzip.compress(capture)

        for missing in (1, 8, 20):
            packets, is_complete = read(packed[:-missing])

            assert not is_complete, missing
            assert len(packets) <= 3


class TestDamage:
    """
    Tests for captures that go on behind the point where Scapy stops
    """
    @pytest.fixture
    def blocks(self, tmp_path):
        """
        Write a pcapng file with one packet, and return it and its packet block
        """
        path = tmp_path / "one.pcapng"
        wrpcapng(str(path), [PACKET])
        content = path.read_bytes()
        size = struct.unpack("<I", content[-4 :])[0]
        return content, content[-size :]

    def test_block_that_claims_to_be_empty(self, blocks, read):
        """
        Verify a block without a possible length is not the end of the capture
        """
        content, block = blocks
        broken = b"\x06\x00\x00\x00" + b"\x00" * 40

        packets, is_complete = read(content + broken + block)

        assert (len(packets), is_complete) == (1, False)

    def test_section_that_claims_to_be_empty(self, blocks, read):
        """
        Verify a section header without a possible length counts, even as the last bytes
        """
        content, _ = blocks
        broken = b"\x0a\x0d\x0d\x0a" + b"\x00" * 4 + b"\x4d\x3c\x2b\x1a"

        packets, is_complete = read(content + broken)

        assert (len(packets), is_complete) == (1, False)

    def test_block_whose_two_lengths_differ(self, blocks, read):
        """
        Verify a block that Scapy refuses after reading all of it is noticed
        """
        content, block = blocks

        packets, is_complete = read(content + block[:-4] + b"\xff" * 4 + block)

        assert (len(packets), is_complete) == (1, False)

    @pytest.mark.parametrize("write", [wrpcap, wrpcapng], ids = ["pcap", "pcapng"])
    def test_compressed_data_damaged_in_the_middle(self, tmp_path, write):
        """
        Verify the packets before data that cannot be unpacked are not lost with it
        """
        path = tmp_path / "damaged.gz"
        contents = [shake_256(bytes([i % 250, i // 250])) for i in range(500)]
        write(str(path), [PACKET / c.hexdigest(700).encode() for c in contents])
        packed = bytearray(gzip.compress(path.read_bytes()))
        middle = len(packed) // 4 * 3
        packed[middle : middle + 1000] = b"\xff" * 1000
        path.write_bytes(packed)

        packets, is_complete = analyze_pcap_file(str(path))

        assert not is_complete
        assert 0 < len(packets) < 500

    def test_disk_that_fails_in_the_middle(self, capture, monkeypatch):
        """
        Verify an error while reading is not taken for the end of the capture
        """
        class FailingDisk(io.RawIOBase):
            """
            Disk that delivers all but the last packet of a capture and then an error
            """
            rest = capture[:-PACKET_SIZE]

            def readable(self):
                """
                Tell Python that this is a file to read from
                """
                return True

            def readinto(self, buffer):
                """
                Hand out the capture in small pieces
                """
                if not self.rest:
                    raise OSError("Input/output error")
                size = min(len(buffer), len(self.rest), 16)
                buffer[: size], self.rest = self.rest[: size], self.rest[size :]
                return size

        monkeypatch.setattr(Path, "open", lambda *_: io.BufferedReader(FailingDisk()))

        packets, is_complete = analyze_pcap_file("on a failing disk")

        assert (len(packets), is_complete) == (2, False)

    def test_capture_that_was_compressed_twice(self, capture, tmp_path):
        """
        Verify it is refused with a reason, and not with a traceback
        """
        path = tmp_path / "twice.gz"
        path.write_bytes(gzip.compress(gzip.compress(capture)))

        with pytest.raises(AnalysisError, match = r"twice\.gz: Not a supported"):
            analyze_pcap_file(str(path))
