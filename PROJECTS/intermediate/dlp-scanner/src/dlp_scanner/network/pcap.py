"""
©AngelaMos | 2026
pcap.py

Reads the TCP and UDP packets of a PCAP or PCAPNG file

dpkt parses the packets, but every frame first needs the decoder for its
link type: Ethernet, loopback, raw IP, or Linux cooked. With a wrong one
it looks like a frame without an IP packet. So a link type that is not
supported is an error, and so is a capture in which none of the frames
holds TCP or UDP. A capture without any frame is not, and neither is a
frame that dpkt cannot decode. IP fragments are not put together, so only
the first one is read.

Key exports:
  read_pcap() - yields packets, at most max_packets unless that is 0
  PacketInfo - addresses, ports, payload, and number of a packet

Connects to:
  network_scanner.py - reads a capture with read_pcap()
  flow_tracker.py - imports PacketInfo
  errors.py - ExtractionError
"""

import os
import struct
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from itertools import repeat
from pathlib import Path
from typing import Any, BinaryIO

from dlp_scanner.errors import ExtractionError


LINKTYPE_NULL: int = 0
LINKTYPE_ETHERNET: int = 1
LINKTYPE_LOOP: int = 108
LINKTYPE_LINUX_SLL: int = 113
LINKTYPE_LINUX_SLL2: int = 276
LINKTYPES_RAW_IP: frozenset[int] = frozenset({12, 14, 101, 228, 229})

ETHERNET_ADDRESSES: bytes = bytes(12)
ETHERTYPE_BYTES: int = 2
SLL_TYPE_OFFSET: int = 14
SLL2_HEADER_BYTES: int = 20
IPV6_VERSION: int = 6

PCAPNG_BLOCK_START_BYTES: int = 12
PCAPNG_SECTION_START: bytes = b"\x0a\x0d\x0d\x0a"
PCAPNG_LITTLE_ENDIAN_MARK: bytes = b"\x4d\x3c\x2b\x1a"

FrameDecoder = Callable[[bytes], Any]


@dataclass(frozen = True, slots = True)
class Frame:
    """
    A frame as it was captured, before its headers are decoded
    """

    number: int
    timestamp: float
    link_type: int
    data: bytes


@dataclass(frozen = True, slots = True)
class PacketInfo:
    """
    Parsed network packet with extracted metadata

    Its number is the one of its frame in the capture, which Wireshark shows
    """

    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    payload: bytes
    raw_length: int
    tcp_flags: int = 0
    tcp_seq: int = 0
    number: int = 0


def read_pcap(
    path: Path,
    max_packets: int = 0,
) -> Iterator[PacketInfo]:
    """
    Read the TCP and UDP packets of a PCAP or PCAPNG file

    Everything that can be read is yielded before an error is raised
    """
    decoders = _frame_decoders()
    unsupported: set[int] = set()
    frame_count = 0
    packet_count = 0

    for frame in _read_frames(path):
        frame_count = frame.number
        decode = decoders.get(frame.link_type)
        if decode is None:
            unsupported.add(frame.link_type)
            continue

        packet = _parse_frame(frame, decode)
        if packet is not None:
            yield packet
            packet_count += 1
            if packet_count == max_packets:
                break

    if unsupported:
        names = ", ".join(str(link_type) for link_type in sorted(unsupported))
        raise ExtractionError(f"link type {names} is not supported")
    if frame_count and not packet_count:
        raise ExtractionError(f"no TCP or UDP found in its {frame_count} frames")


def _read_frames(path: Path) -> Iterator[Frame]:
    """
    Read the frames of a capture, each with the link type of its interface
    """
    import dpkt

    with open(path, "rb") as file, open(path, "rb") as blocks:
        try:
            reader = dpkt.pcap.UniversalReader(file)
        except (dpkt.Error, ValueError) as exc:
            raise ExtractionError("not a PCAP or PCAPNG file") from exc

        link_types = (
            _packet_link_types(blocks)
            if isinstance(reader,
                          dpkt.pcapng.Reader) else repeat(reader.datalink())
        )
        number = 0
        try:
            for (timestamp, data), link_type in zip(reader, link_types, strict = False):
                number += 1
                yield Frame(number, timestamp, link_type, data)
        except (dpkt.Error, struct.error, ValueError, IndexError) as exc:
            raise ExtractionError(f"damaged after frame {number}") from exc


def _packet_link_types(file: BinaryIO) -> Iterator[int]:
    """
    Read the link type of the interface that each packet of a PCAPNG came from

    dpkt decodes the packets, but only tells the link type of the first
    interface. A capture of several can mix them
    """
    from dpkt import pcapng

    order = "<"
    link_types: list[int] = []
    while block := file.read(PCAPNG_BLOCK_START_BYTES):
        if block.startswith(PCAPNG_SECTION_START):
            order = "<" if block.endswith(PCAPNG_LITTLE_ENDIAN_MARK) else ">"
            link_types = []

        kind, length, first_field = struct.unpack(f"{order}IIH2x", block)
        if kind == pcapng.PCAPNG_BT_IDB:
            link_types.append(first_field)
        elif kind == pcapng.PCAPNG_BT_PB:
            yield link_types[first_field]
        elif kind == pcapng.PCAPNG_BT_EPB:
            yield link_types[struct.unpack(f"{order}8xI", block)[0]]
        file.seek(length - len(block), os.SEEK_CUR)


def _frame_decoders() -> dict[int, FrameDecoder]:
    """
    Map every link type that can be read to the decoder of its frames

    Linux writes cooked frames for the interface "any". They name their
    protocol like Ethernet and can hold VLAN tags, so they are decoded as
    Ethernet frames without addresses
    """
    import dpkt

    ethernet = dpkt.ethernet.Ethernet

    def decode_sll(frame: bytes) -> Any:
        """
        Decode a cooked frame, whose header ends with the protocol
        """
        return ethernet(ETHERNET_ADDRESSES + frame[SLL_TYPE_OFFSET :])

    def decode_sll2(frame: bytes) -> Any:
        """
        Decode a cooked frame of version 2, whose header starts with the protocol
        """
        protocol, packet = frame[: ETHERTYPE_BYTES], frame[SLL2_HEADER_BYTES :]
        return ethernet(ETHERNET_ADDRESSES + protocol + packet)

    return {
        LINKTYPE_ETHERNET: ethernet,
        LINKTYPE_LINUX_SLL: decode_sll,
        LINKTYPE_LINUX_SLL2: decode_sll2,
        LINKTYPE_NULL: dpkt.loopback.Loopback,
        LINKTYPE_LOOP: dpkt.loopback.Loopback,
        **dict.fromkeys(LINKTYPES_RAW_IP,
                        _decode_ip),
    }


def _decode_ip(packet: bytes) -> Any:
    """
    Decode an IP packet that has no other header in front to tell its version
    """
    import dpkt

    is_ipv6 = packet[0] >> 4 == IPV6_VERSION
    return dpkt.ip6.IP6(packet) if is_ipv6 else dpkt.ip.IP(packet)


def _parse_frame(frame: Frame, decode: FrameDecoder) -> PacketInfo | None:
    """
    Find the TCP or UDP packet in a frame, or in a tunnel that it belongs to

    dpkt raises errors of any kind for a malformed frame, which is skipped
    """
    import dpkt

    try:
        layer = decode(frame.data)
    except Exception:
        return None

    ip: Any = None
    while not isinstance(layer, dpkt.tcp.TCP | dpkt.udp.UDP):
        is_quote = isinstance(layer, dpkt.icmp.ICMP | dpkt.icmp6.ICMP6)
        if is_quote or not isinstance(layer, dpkt.Packet):
            return None
        if isinstance(layer, dpkt.ip.IP | dpkt.ip6.IP6):
            ip = layer
        layer = layer.data

    is_tcp = isinstance(layer, dpkt.tcp.TCP)
    return PacketInfo(
        timestamp = frame.timestamp,
        src_ip = dpkt.utils.inet_to_str(ip.src),
        dst_ip = dpkt.utils.inet_to_str(ip.dst),
        src_port = layer.sport,
        dst_port = layer.dport,
        protocol = "tcp" if is_tcp else "udp",
        payload = bytes(layer.data),
        raw_length = len(frame.data),
        tcp_flags = layer.flags if is_tcp else 0,
        tcp_seq = layer.seq if is_tcp else 0,
        number = frame.number,
    )
