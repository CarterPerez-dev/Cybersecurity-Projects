"""
©AngelaMos | 2026
captures.py

Builds network traffic and capture files for the tests

tcp_frame() and udp_frame() return a whole Ethernet frame, over IPv4 or
IPv6 depending on the addresses. A PCAPNG file gets an interface for each
link type, so it can hold frames of several kinds, which a PCAP file cannot.

Key exports:
  tcp_frame(), udp_frame() - one packet, from CLIENT to SERVER by default
  http_request(), http_response(), dns_query() - payloads to put into it
  write_pcap(), write_pcapng() - save frames as a capture

Connects to:
  test_pcap.py, test_protocols.py - read what is built here
  test_network_scanner.py, test_finding_locations.py - scan it
"""

import socket
import struct
from pathlib import Path

import dpkt


CLIENT = "10.0.0.5"
SERVER = "93.184.216.34"
RESOLVER = "8.8.8.8"

SEQ_MODULUS = 1 << 32

ETHERNET = 1
SECTION_BLOCK = 0x0A0D0D0A
INTERFACE_BLOCK = 1
PACKET_BLOCK = 6
BYTE_ORDER_MARK = 0x1A2B3C4D


def tcp_frame(
    payload: bytes,
    *,
    src: str = CLIENT,
    dst: str = SERVER,
    sport: int = 40000,
    dport: int = 80,
    seq: int = 1,
) -> bytes:
    """
    Build an Ethernet frame carrying one TCP segment
    """
    segment = dpkt.tcp.TCP(
        sport = sport,
        dport = dport,
        seq = seq % SEQ_MODULUS,
        flags = dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH,
        data = payload,
    )
    return ethernet_frame(ip_packet(src, dst, dpkt.ip.IP_PROTO_TCP, segment))


def udp_frame(
    payload: bytes,
    *,
    src: str = CLIENT,
    dst: str = SERVER,
    sport: int = 5140,
    dport: int = 514,
) -> bytes:
    """
    Build an Ethernet frame carrying one UDP datagram
    """
    datagram = dpkt.udp.UDP(sport = sport, dport = dport, data = payload)
    datagram.ulen = len(datagram)
    return ethernet_frame(ip_packet(src, dst, dpkt.ip.IP_PROTO_UDP, datagram))


def ip_packet(src: str, dst: str, protocol: int, data: dpkt.Packet | bytes) -> bytes:
    """
    Build an IPv4 or IPv6 packet, depending on the addresses
    """
    if ":" in src:
        packet = dpkt.ip6.IP6(
            src = socket.inet_pton(socket.AF_INET6,
                                   src),
            dst = socket.inet_pton(socket.AF_INET6,
                                   dst),
            nxt = protocol,
            plen = len(data),
            data = data,
        )
        return bytes(packet)

    packet = dpkt.ip.IP(
        src = socket.inet_aton(src),
        dst = socket.inet_aton(dst),
        p = protocol,
        data = data,
    )
    packet.len = len(packet)
    return bytes(packet)


def ethertype(packet: bytes) -> bytes:
    """
    Tell the Ethernet type of an IP packet
    """
    is_ipv6 = packet[0] >> 4 == 6
    kind = dpkt.ethernet.ETH_TYPE_IP6 if is_ipv6 else dpkt.ethernet.ETH_TYPE_IP
    return kind.to_bytes(2)


def ethernet_frame(packet: bytes) -> bytes:
    """
    Put an IP packet into an Ethernet frame
    """
    return bytes(12) + ethertype(packet) + packet


def write_pcap(path: Path, frames: list[bytes], link_type: int = ETHERNET) -> str:
    """
    Save frames as a capture file and return its path
    """
    with path.open("wb") as f:
        writer = dpkt.pcap.Writer(f, linktype = link_type)
        for second, frame in enumerate(frames):
            writer.writepkt(frame, ts = second)
    return str(path)


def write_pcapng(path: Path, frames: list[tuple[int, bytes]], order: str = "<") -> str:
    """
    Save frames with their link types, one interface for each, as PCAPNG
    """
    link_types = list(dict.fromkeys(link_type for link_type, _ in frames))
    section = struct.pack(f"{order}IHHq", BYTE_ORDER_MARK, 1, 0, -1)
    blocks = [(SECTION_BLOCK, section)]
    for link_type in link_types:
        blocks.append((INTERFACE_BLOCK, struct.pack(f"{order}HHI", link_type, 0, 0)))
    for link_type, frame in frames:
        interface = link_types.index(link_type)
        head = struct.pack(f"{order}5I", interface, 0, 0, len(frame), len(frame))
        blocks.append((PACKET_BLOCK, head + frame + bytes(-len(frame) % 4)))

    with path.open("wb") as f:
        for kind, body in blocks:
            length = len(body) + 12
            f.write(struct.pack(f"{order}II", kind, length) + body)
            f.write(struct.pack(f"{order}I", length))
    return str(path)


def http_request(body: str, headers: str = "") -> bytes:
    """
    Build a POST request
    """
    return (
        f"POST /api HTTP/1.1\r\nHost: api.corp.org\r\n{headers}"
        f"Content-Length: {len(body)}\r\n\r\n{body}"
    ).encode()


def http_response(body: str | bytes, headers: str = "") -> bytes:
    """
    Build a 200 response
    """
    content = body.encode() if isinstance(body, str) else body
    head = f"HTTP/1.1 200 OK\r\nServer: x\r\n{headers}Content-Length: {len(content)}"
    return f"{head}\r\n\r\n".encode() + content


def http_chunks(body: bytes, size: int = 1000) -> bytes:
    """
    Split a body into chunks, with the empty one that ends it
    """
    pieces = [body[i : i + size] for i in range(0, len(body), size)]
    return b"".join(b"%x\r\n%s\r\n" % (len(p), p) for p in [*pieces, b""])


def dns_query(
    name: str,
    qtype: int = dpkt.dns.DNS_A,
    flags: int = dpkt.dns.DNS_RD
) -> bytes:
    """
    Build a DNS query for one name
    """
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
    header = struct.pack(">HHHHHH", 1, flags, 1, 0, 0, 0)
    return header + labels + struct.pack(">BHH", 0, qtype, dpkt.dns.DNS_IN)


def dns_response(name: str, qtype: int = dpkt.dns.DNS_A) -> bytes:
    """
    Build an empty answer, which repeats the question
    """
    return dns_query(name, qtype, flags = dpkt.dns.DNS_QR | dpkt.dns.DNS_RD)
