"""
©AngelaMos | 2026
test_pcap.py

Tests for reading packets from captures

LINK_LAYERS wraps an IP packet like the supported kinds of interface do, and
the same packet has to come out every time. A WiFi capture, or one cut off in
a frame header, has to raise an ExtractionError with the reason. Frames that
make no sense are skipped, and random ones must not raise anything else.

Tests:
  read_pcap() - link types, PCAPNG, tunnels, frame numbers, and bad files
  PacketInfo - default values, and that it is frozen

Connects to:
  pcap.py, errors.py - read_pcap(), PacketInfo, and ExtractionError
  captures.py - builds frames and capture files
"""

import random
from dataclasses import FrozenInstanceError
from pathlib import Path

import dpkt
import pytest

from dlp_scanner.errors import ExtractionError
from dlp_scanner.network.pcap import PacketInfo, read_pcap
from tests.captures import (
    CLIENT,
    ETHERNET,
    SERVER,
    ethernet_frame,
    ethertype,
    ip_packet,
    tcp_frame,
    udp_frame,
    write_pcap,
    write_pcapng,
)


CLIENT_V6 = "2001:db8::5"
SERVER_V6 = "2001:db8::1"
RAW_IP = 101
WIFI = 105
VLAN_TAG = b"\x81\x00\x00\x0a"
ETHERNET_HEADER = 14
IPV4 = tcp_frame(b"hello")[ETHERNET_HEADER :]
IPV6 = tcp_frame(b"hello", src = CLIENT_V6, dst = SERVER_V6)[ETHERNET_HEADER :]
ARP = bytes(
    dpkt.ethernet.Ethernet(type = dpkt.ethernet.ETH_TYPE_ARP,
                           data = dpkt.arp.ARP())
)
LINK_LAYERS = {
    "ethernet": (1, lambda ip: bytes(12) + ethertype(ip) + ip),
    "vlan": (1, lambda ip: bytes(12) + VLAN_TAG + ethertype(ip) + ip),
    "linux cooked": (113, lambda ip: bytes(14) + ethertype(ip) + ip),
    "vlan in linux cooked": (
        113,
        lambda ip: bytes(14) + VLAN_TAG + ethertype(ip) + ip,
    ),
    "linux cooked v2": (276, lambda ip: ethertype(ip) + bytes(18) + ip),
    "raw ip": (101, lambda ip: ip),
    "raw ip on bsd": (12, lambda ip: ip),
    "raw ip on openbsd": (14, lambda ip: ip),
    "loopback, little-endian": (0, lambda ip: _family(ip).to_bytes(4, "little") + ip),
    "loopback, big-endian": (0, lambda ip: _family(ip).to_bytes(4, "big") + ip),
    "openbsd loopback": (108, lambda ip: _family(ip).to_bytes(4, "big") + ip),
}


def _family(packet: bytes) -> int:
    """
    Tell the address family that macOS writes for an IP packet
    """
    return 30 if packet[0] >> 4 == 6 else 2


def _collect(path: str) -> tuple[list[PacketInfo], str]:
    """
    Read a capture and the reason why it could not be read completely
    """
    packets: list[PacketInfo] = []
    try:
        packets.extend(read_pcap(Path(path)))
    except ExtractionError as exc:
        return packets, str(exc)
    return packets, ""


class TestPacketInfo:
    def test_tcp_packet_construction(self) -> None:
        pkt = PacketInfo(
            timestamp = 1000.0,
            src_ip = "192.168.1.1",
            dst_ip = "10.0.0.1",
            src_port = 12345,
            dst_port = 80,
            protocol = "tcp",
            payload = b"hello",
            raw_length = 100,
            tcp_flags = 0x02,
            tcp_seq = 1000,
        )
        assert pkt.src_ip == "192.168.1.1"
        assert pkt.dst_ip == "10.0.0.1"
        assert pkt.protocol == "tcp"
        assert pkt.payload == b"hello"
        assert pkt.tcp_seq == 1000

    def test_udp_packet_defaults(self) -> None:
        pkt = PacketInfo(
            timestamp = 1000.0,
            src_ip = "10.0.0.1",
            dst_ip = "8.8.8.8",
            src_port = 54321,
            dst_port = 53,
            protocol = "udp",
            payload = b"\x00",
            raw_length = 50,
        )
        assert pkt.tcp_flags == 0
        assert pkt.tcp_seq == 0
        assert pkt.protocol == "udp"

    def test_packet_is_frozen(self) -> None:
        pkt = PacketInfo(
            timestamp = 1.0,
            src_ip = "1.1.1.1",
            dst_ip = "2.2.2.2",
            src_port = 1,
            dst_port = 2,
            protocol = "tcp",
            payload = b"",
            raw_length = 0,
        )
        with pytest.raises(FrozenInstanceError):
            pkt.src_ip = "changed"


class TestLinkLayers:
    @pytest.mark.parametrize("link_layer", LINK_LAYERS)
    @pytest.mark.parametrize(
        ("packet",
         "addresses"),
        [
            (IPV4,
             (CLIENT,
              SERVER)),
            (IPV6,
             (CLIENT_V6,
              SERVER_V6)),
        ],
        ids = ["ipv4",
               "ipv6"],
    )
    def test_packet_is_found_in_each(
        self,
        tmp_path: Path,
        link_layer: str,
        packet: bytes,
        addresses: tuple[str,
                         str],
    ) -> None:
        link_type, wrap = LINK_LAYERS[link_layer]
        path = write_pcap(tmp_path / "a.pcap", [wrap(packet)], link_type)
        packets, problem = _collect(path)
        assert [(p.src_ip, p.dst_ip) for p in packets] == [addresses]
        assert [(p.src_port,
                 p.dst_port,
                 p.payload) for p in packets] == [(40000,
                                                   80,
                                                   b"hello")]
        assert problem == ""

    @pytest.mark.parametrize(("link_type", "packet"), [(228, IPV4), (229, IPV6)])
    def test_link_types_of_one_ip_version(
        self,
        tmp_path: Path,
        link_type: int,
        packet: bytes,
    ) -> None:
        packets, _ = _collect(write_pcap(tmp_path / "a.pcap", [packet], link_type))
        assert [p.payload for p in packets] == [b"hello"]

    def test_udp_over_ipv6(self, tmp_path: Path) -> None:
        frame = udp_frame(b"hello", src = CLIENT_V6, dst = SERVER_V6)
        packets, _ = _collect(write_pcap(tmp_path / "a.pcap", [frame]))
        assert [(p.protocol, p.payload) for p in packets] == [("udp", b"hello")]

    @pytest.mark.parametrize(
        ("protocol",
         "content"),
        [
            (4,
             IPV4),
            (41,
             IPV6),
            (47,
             b"\x00\x00\x08\x00" + IPV4),
        ],
        ids = ["ip-in-ip",
               "6in4",
               "gre"],
    )
    def test_tunnel_is_read_with_the_inner_addresses(
        self,
        tmp_path: Path,
        protocol: int,
        content: bytes,
    ) -> None:
        outer = ip_packet("192.0.2.1", "192.0.2.2", protocol, content)
        path = write_pcap(tmp_path / "a.pcap", [ethernet_frame(outer)])
        packets, _ = _collect(path)
        assert [p.payload for p in packets] == [b"hello"]
        assert packets[0].src_ip in (CLIENT, CLIENT_V6)


class TestPcapng:
    @pytest.mark.parametrize("order", ["<", ">"])
    def test_every_interface_has_its_own_link_type(
        self,
        tmp_path: Path,
        order: str,
    ) -> None:
        frames = [
            (RAW_IP,
             IPV4),
            (ETHERNET,
             tcp_frame(b"from ethernet")),
            (RAW_IP,
             IPV6),
        ]
        path = write_pcapng(tmp_path / "a.pcapng", frames, order)
        packets, problem = _collect(path)
        assert [(p.number,
                 p.payload) for p in packets] == [
                     (1,
                      b"hello"),
                     (2,
                      b"from ethernet"),
                     (3,
                      b"hello"),
                 ]
        assert problem == ""

    def test_sections_number_their_interfaces_separately(self, tmp_path: Path) -> None:
        first = write_pcapng(tmp_path / "1.pcapng", [(RAW_IP, IPV4)])
        second = write_pcapng(tmp_path / "2.pcapng", [(ETHERNET, tcp_frame(b"second"))])
        joined = tmp_path / "joined.pcapng"
        joined.write_bytes(Path(first).read_bytes() + Path(second).read_bytes())
        packets, _ = _collect(str(joined))
        assert [p.payload for p in packets] == [b"hello", b"second"]

    def test_interface_that_cannot_be_read_does_not_hide_the_others(
        self,
        tmp_path: Path,
    ) -> None:
        frames = [(WIFI, bytes(60)), (ETHERNET, tcp_frame(b"hello"))]
        packets, problem = _collect(write_pcapng(tmp_path / "a.pcapng", frames))
        assert [p.number for p in packets] == [2]
        assert problem == f"link type {WIFI} is not supported"


class TestFrameNumbers:
    def test_frames_without_tcp_or_udp_are_counted(self, tmp_path: Path) -> None:
        frames = [ARP, tcp_frame(b"one"), ARP, udp_frame(b"two")]
        packets, problem = _collect(write_pcap(tmp_path / "a.pcap", frames))
        assert [(p.number, p.payload) for p in packets] == [(2, b"one"), (4, b"two")]
        assert problem == ""

    def test_maximum_counts_the_packets_that_are_scanned(self, tmp_path: Path) -> None:
        frames = [ARP, tcp_frame(b"one"), ARP, tcp_frame(b"two"), tcp_frame(b"three")]
        path = Path(write_pcap(tmp_path / "a.pcap", frames))
        assert [p.payload for p in read_pcap(path, max_packets = 2)] == [b"one", b"two"]


class TestCapturesThatCannotBeRead:
    def test_unsupported_link_type(self, tmp_path: Path) -> None:
        path = write_pcap(tmp_path / "a.pcap", [bytes(60)] * 5, WIFI)
        assert _collect(path) == ([], f"link type {WIFI} is not supported")

    def test_no_frame_holds_tcp_or_udp(self, tmp_path: Path) -> None:
        path = write_pcap(tmp_path / "a.pcap", [ARP] * 3)
        assert _collect(path) == ([], "no TCP or UDP found in its 3 frames")

    def test_capture_without_frames_is_empty(self, tmp_path: Path) -> None:
        assert _collect(write_pcap(tmp_path / "a.pcap", [])) == ([], "")

    @pytest.mark.parametrize(
        ("src",
         "dst",
         "protocol",
         "error"),
        [
            (
                SERVER,
                CLIENT,
                dpkt.ip.IP_PROTO_ICMP,
                b"\x03\x03\x00\x00" + bytes(4) + IPV4
            ),
            (
                SERVER_V6,
                CLIENT_V6,
                dpkt.ip.IP_PROTO_ICMP6,
                b"\x01\x04\x00\x00" + bytes(4) + IPV6
            ),
        ],
        ids = ["ipv4",
               "ipv6"],
    )
    def test_packet_quoted_by_an_icmp_error_was_not_captured(
        self,
        tmp_path: Path,
        src: str,
        dst: str,
        protocol: int,
        error: bytes,
    ) -> None:
        packet = ip_packet(src, dst, protocol, error)
        path = write_pcap(tmp_path / "a.pcap", [ethernet_frame(packet)])
        assert _collect(path)[0] == []

    @pytest.mark.parametrize("content", [b"", b"\xd4\xc3\xb2\xa1", b"SSN 456-78-9012"])
    def test_other_file(self, tmp_path: Path, content: bytes) -> None:
        path = tmp_path / "notes.txt"
        path.write_bytes(content)
        assert _collect(str(path)) == ([], "not a PCAP or PCAPNG file")

    def test_capture_that_ends_inside_a_frame_header(self, tmp_path: Path) -> None:
        path = Path(write_pcap(tmp_path / "a.pcap", [tcp_frame(b"hello")] * 2))
        frame_size = len(tcp_frame(b"hello"))
        path.write_bytes(path.read_bytes()[:-frame_size - 6])
        packets, problem = _collect(str(path))
        assert [p.payload for p in packets] == [b"hello"]
        assert problem == "damaged after frame 1"

    @pytest.mark.parametrize("link_type", [0, 1, 101, 108, 113, 276])
    def test_random_frames_never_raise(self, tmp_path: Path, link_type: int) -> None:
        rng = random.Random(link_type)
        starts = [b"", IPV4[: 20], IPV6[: 40], tcp_frame(b"")[: 34], bytes(12)]
        frames = [
            rng.choice(starts) + rng.randbytes(rng.randint(0,
                                                           80)) for _ in range(2000)
        ]
        path = write_pcap(tmp_path / "a.pcap", [*frames, IPV4], link_type)
        _collect(path)

    def test_deeply_nested_tunnel_is_skipped(self, tmp_path: Path) -> None:
        packet = IPV4
        for _ in range(3000):
            packet = b"\x45\x00\x00\x00" + bytes(5) + b"\x04" + bytes(10) + packet
        frames = [ethernet_frame(packet), tcp_frame(b"hello")]
        packets, _ = _collect(write_pcap(tmp_path / "a.pcap", frames))
        assert [p.number for p in packets] == [2]
