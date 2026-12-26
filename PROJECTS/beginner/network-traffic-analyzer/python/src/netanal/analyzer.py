"""
ⒸAngelaMos | 2026
analyzer.py

Protocol dissection and packet analysis using Scapy layers

Inspects raw Scapy packets and extracts structured data into PacketInfo.
Addresses come from the outermost IPv4 or IPv6 header, and the protocol from
the header directly behind it. ICMP errors and tunnels carry complete packets of
their own, which belong to other hosts and are not looked at. DNS is recognized
first (since DNS runs over TCP or UDP), then HTTP and HTTPS by port, then the
transport protocol. Frames that are neither IP nor ARP count as OTHER.

The size of a packet is its length on the wire. A capture made with a snap length
holds only the beginning of each packet, and states the full length next to it.

Key exports:
  identify_protocol() - Returns the highest-level Protocol for a packet
  extract_packet_info() - Parses a Scapy packet into PacketInfo
  extract_dns_info() - Pulls query name or answer records from a DNS packet
  get_packet_summary() - Returns a one-line human-readable description of a packet
  analyze_pcap_file() - Reads a pcap file with PcapReader and returns a list of PacketInfo
  is_truncated() - Tells whether a pcap file ends in the middle of a record

Connects to:
  models.py - imports PacketInfo, Protocol
  constants.py - imports GZIP_MAGIC, DefaultIPs, IPProtocols, PcapLayout, PcapngLayout, Ports
  exceptions.py - raises AnalysisError for files that cannot be read
  capture.py - calls extract_packet_info() in the consumer thread
  main.py - calls analyze_pcap_file() and is_truncated() for analyze, stats, export, and chart commands
"""

import os
import zlib
from collections.abc import Generator
from contextlib import contextmanager
from gzip import GzipFile
from io import BufferedIOBase
from pathlib import Path

from scapy.error import Scapy_Exception
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import (
    IP,
    TCP,
    UDP,
)
from scapy.layers.inet6 import (
    IPv6,
    IPv6ExtHdrDestOpt,
    IPv6ExtHdrFragment,
    IPv6ExtHdrHopByHop,
    IPv6ExtHdrRouting,
    IPv6ExtHdrSegmentRouting,
)
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet
from scapy.utils import PcapReader

from netanal.constants import (
    GZIP_MAGIC,
    DefaultIPs,
    IPProtocols,
    PcapLayout,
    PcapngLayout,
    Ports,
)
from netanal.exceptions import AnalysisError, describe
from netanal.models import PacketInfo, Protocol


IPV6_EXTENSION_HEADERS = (
    IPv6ExtHdrDestOpt,
    IPv6ExtHdrFragment,
    IPv6ExtHdrHopByHop,
    IPv6ExtHdrRouting,
    IPv6ExtHdrSegmentRouting,
)

PROTOCOLS_BY_NUMBER: dict[int,
                          Protocol] = {
                              IPProtocols.ICMP: Protocol.ICMP,
                              IPProtocols.TCP: Protocol.TCP,
                              IPProtocols.UDP: Protocol.UDP,
                              IPProtocols.ICMPV6: Protocol.ICMP,
                          }


def _find_ip_header(packet: Packet) -> Packet | None:
    """
    Find the outermost IPv4 or IPv6 header
    """
    return next(
        (layer for layer in packet.iterpayloads() if isinstance(layer, IP | IPv6)),
        None,
    )


def _find_transport(ip_header: Packet) -> tuple[int, Packet]:
    """
    Get the protocol number an IP packet carries and the header behind it
    """
    if isinstance(ip_header, IP):
        return ip_header.proto, ip_header.payload

    header = ip_header
    while isinstance(header.payload, IPV6_EXTENSION_HEADERS):
        header = header.payload
    return header.nh, header.payload


def _arp_address(address: str | bytes) -> str:
    """
    Get an address from an ARP frame, where Scapy leaves all but IP addresses as bytes
    """
    return address if isinstance(address, str) else DefaultIPs.UNKNOWN


def identify_protocol(packet: Packet) -> Protocol:
    """
    Identify the highest level protocol in a packet
    """
    ip_header = _find_ip_header(packet)
    if ip_header is None:
        return Protocol.ARP if packet.haslayer(ARP) else Protocol.OTHER

    number, transport = _find_transport(ip_header)

    if isinstance(transport, TCP | UDP):
        ports = (transport.sport, transport.dport)
        if isinstance(transport.payload, DNS):
            return Protocol.DNS
        if isinstance(transport, UDP) and Ports.DNS in ports:
            return Protocol.DNS
        if isinstance(transport, TCP) and Ports.HTTP in ports:
            return Protocol.HTTP
        if isinstance(transport, TCP) and Ports.HTTPS in ports:
            return Protocol.HTTPS

    return PROTOCOLS_BY_NUMBER.get(number, Protocol.OTHER)


def extract_packet_info(packet: Packet) -> PacketInfo:
    """
    Extract relevant information from a Scapy packet
    """
    timestamp = float(packet.time) if hasattr(packet, "time") else 0.0
    size = packet.wirelen or len(packet)

    src_mac: str | None = None
    dst_mac: str | None = None
    src_ip: str = DefaultIPs.UNKNOWN
    dst_ip: str = DefaultIPs.UNKNOWN
    src_port: int | None = None
    dst_port: int | None = None

    if isinstance(packet, Ether):
        src_mac = packet.src
        dst_mac = packet.dst

    ip_header = _find_ip_header(packet)
    if ip_header is not None:
        src_ip = ip_header.src
        dst_ip = ip_header.dst
        _, transport = _find_transport(ip_header)
        if isinstance(transport, TCP | UDP):
            src_port = transport.sport
            dst_port = transport.dport
    elif packet.haslayer(ARP):
        arp_layer = packet[ARP]
        src_ip = _arp_address(arp_layer.psrc)
        dst_ip = _arp_address(arp_layer.pdst)

    protocol = identify_protocol(packet)

    return PacketInfo(
        timestamp = timestamp,
        src_ip = src_ip,
        dst_ip = dst_ip,
        protocol = protocol,
        size = size,
        src_port = src_port,
        dst_port = dst_port,
        src_mac = src_mac,
        dst_mac = dst_mac,
    )


def extract_dns_info(packet: Packet) -> dict[str, str | list[str]] | None:
    """
    Extract DNS query and response information from a packet
    """
    ip_header = _find_ip_header(packet)
    if ip_header is None:
        return None

    _, transport = _find_transport(ip_header)
    if not isinstance(transport, TCP | UDP) or not isinstance(transport.payload, DNS):
        return None

    dns_layer = transport.payload
    info: dict[str, str | list[str]] = {}

    if dns_layer.qr == 0:
        info["type"] = "query"
        # Scapy leaves a question that it cannot dissect as raw bytes without a name,
        # and the sender of a readable one can put any bytes into its name
        question = next(iter(dns_layer.qd), None)
        if isinstance(question, DNSQR):
            name = question.qname.decode(errors = "backslashreplace")
            info["query_name"] = name.rstrip(".")
    else:
        info["type"] = "response"
        answers: list[str] = []
        if dns_layer.an:
            for i in range(dns_layer.ancount):
                try:
                    rr = dns_layer.an[i]
                    if hasattr(rr, "rdata"):
                        answers.append(str(rr.rdata))
                except (IndexError, AttributeError):
                    continue
        info["answers"] = answers

    return info


def get_packet_summary(packet: Packet) -> str:
    """
    Generate a human readable summary of a packet
    """
    info = extract_packet_info(packet)

    summary_parts = [
        f"{info.protocol.value}",
        f"{info.src_ip}",
    ]

    if info.src_port:
        summary_parts.append(f":{info.src_port}")

    summary_parts.append(" -> ")
    summary_parts.append(info.dst_ip)

    if info.dst_port:
        summary_parts.append(f":{info.dst_port}")

    summary_parts.append(f" ({info.size} bytes)")

    return "".join(summary_parts)


@contextmanager
def _reading(filepath: str) -> Generator[None]:
    """
    Raise AnalysisError for whatever makes a capture file unreadable
    """
    try:
        yield
    except (OSError, EOFError, zlib.error, Scapy_Exception) as e:
        raise AnalysisError(f"Cannot read {filepath}: {describe(e)}") from e


def analyze_pcap_file(filepath: str) -> list[PacketInfo]:
    """
    Analyze packets from a pcap file using
    memory efficient PcapReader
    """
    with _reading(filepath), PcapReader(filepath) as reader:
        return [extract_packet_info(packet) for packet in reader]


def is_truncated(filepath: str) -> bool:
    """
    Check whether a pcap or pcapng file ends in the middle of a record
    """
    # A pipe cannot be read twice, and opening a named one again waits forever
    if not Path(filepath).is_file():
        return False

    with _reading(filepath), Path(filepath).open("rb") as raw:
        compressed = raw.read(len(GZIP_MAGIC)) == GZIP_MAGIC
        raw.seek(0)
        try:
            return _ends_inside_record(GzipFile(fileobj = raw) if compressed else raw)
        except (EOFError, zlib.error):
            return True


def _ends_inside_record(file: BufferedIOBase) -> bool:
    """
    Follow the lengths stored in a capture file and compare them with its size
    """
    size = file.seek(0, os.SEEK_END)
    file.seek(0)
    magic = file.read(len(PcapngLayout.MAGIC))
    is_pcapng = magic == PcapngLayout.MAGIC
    little_endian = magic in PcapLayout.LITTLE_ENDIAN_MAGICS
    position = 0 if is_pcapng else PcapLayout.FILE_HEADER_SIZE

    while position < size:
        file.seek(position)
        if is_pcapng:
            header = file.read(PcapngLayout.BLOCK_HEADER_SIZE)
            if header.startswith(PcapngLayout.MAGIC):
                little_endian = header.endswith(PcapngLayout.LITTLE_ENDIAN_MAGIC)
            length = _read_length(header[PcapngLayout.BLOCK_LENGTH], little_endian)
            if length < PcapngLayout.BLOCK_HEADER_SIZE:
                return True
            position += length
        else:
            header = file.read(PcapLayout.RECORD_HEADER_SIZE)
            length = _read_length(header[PcapLayout.PACKET_LENGTH], little_endian)
            position += PcapLayout.RECORD_HEADER_SIZE + length

    return position > size


def _read_length(field: bytes, little_endian: bool) -> int:
    """
    Decode a length field in the byte order of the capture file
    """
    return int.from_bytes(field, "little" if little_endian else "big")


__all__ = [
    "analyze_pcap_file",
    "extract_dns_info",
    "extract_packet_info",
    "get_packet_summary",
    "identify_protocol",
    "is_truncated",
]
