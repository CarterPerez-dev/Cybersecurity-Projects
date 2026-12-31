"""
©AngelaMos | 2026
flow_tracker.py

Groups packets into flows and puts their payloads back together

Both directions of a conversation are one flow, but each side is put
together by itself, because client and server number their bytes
independently. TCP segments are sorted by sequence number, and bytes that
were sent twice are dropped. UDP datagrams stay in the order in which they
arrived. A packet that the capture missed leaves no mark in the stream.

Key exports:
  FlowTracker - sorts packets into flows
  FlowStats - one flow with the segments of each sender
  reassemble_sides() - one byte stream for each sender
  describe_direction() - "sender -> receiver" for a report

Connects to:
  pcap.py - PacketInfo
  network_scanner.py - fills the tracker and scans the streams
"""

from dataclasses import dataclass, field

import structlog

from dlp_scanner.network.pcap import PacketInfo


log = structlog.get_logger()

FlowKey = tuple[str, str, int, int, str]
Endpoint = tuple[str, int]
Segment = tuple[int, bytes]

SEQ_MODULUS: int = 1 << 32
SEQ_HALF_RANGE: int = 1 << 31


@dataclass(slots = True)
class FlowStats:
    """
    Aggregated statistics for a network flow
    """

    src_ip: str = ""
    dst_ip: str = ""
    src_port: int = 0
    dst_port: int = 0
    protocol: str = ""
    packet_count: int = 0
    total_bytes: int = 0
    start_time: float = 0.0
    end_time: float = 0.0
    segments: dict[Endpoint, list[Segment]] = field(default_factory = dict)

    def describe_from(self, sender: Endpoint) -> str:
        """
        Name both ends of the flow, starting with the one that sent the data
        """
        source = (self.src_ip, self.src_port)
        target = (self.dst_ip, self.dst_port)
        return describe_direction(sender, target if sender == source else source)


class FlowTracker:
    """
    Tracks and reassembles network flows from packets
    """
    def __init__(self) -> None:
        self._flows: dict[FlowKey, FlowStats] = {}

    def add_packet(self, packet: PacketInfo) -> None:
        """
        Add a packet to its corresponding flow
        """
        key = make_flow_key(packet)
        flow = self._flows.get(key)

        if flow is None:
            flow = FlowStats(
                src_ip = packet.src_ip,
                dst_ip = packet.dst_ip,
                src_port = packet.src_port,
                dst_port = packet.dst_port,
                protocol = packet.protocol,
                start_time = packet.timestamp,
            )
            self._flows[key] = flow

        flow.packet_count += 1
        flow.total_bytes += len(packet.payload)
        flow.end_time = packet.timestamp

        if packet.payload:
            sender = (packet.src_ip, packet.src_port)
            segments = flow.segments.setdefault(sender, [])
            segments.append((packet.tcp_seq, packet.payload))

    def get_flows(self) -> list[FlowStats]:
        """
        Return all tracked flows
        """
        return list(self._flows.values())

    def get_flow(self, key: FlowKey) -> FlowStats | None:
        """
        Get a specific flow by key
        """
        return self._flows.get(key)

    @property
    def flow_count(self) -> int:
        """
        Return the number of tracked flows
        """
        return len(self._flows)


def make_flow_key(
    packet: PacketInfo,
) -> FlowKey:
    """
    Create a bidirectional flow key from a packet

    TCP and UDP ports are independent, so two hosts can use the same pair of
    ports for a flow of each
    """
    forward = (
        packet.src_ip,
        packet.dst_ip,
        packet.src_port,
        packet.dst_port,
        packet.protocol,
    )
    reverse = (
        packet.dst_ip,
        packet.src_ip,
        packet.dst_port,
        packet.src_port,
        packet.protocol,
    )
    return min(forward, reverse)


def describe_direction(sender: Endpoint, receiver: Endpoint) -> str:
    """
    Name two endpoints in the direction that data went between them
    """
    return " -> ".join(
        f"[{address}]:{port}" if ":" in address else f"{address}:{port}"
        for address, port in (sender, receiver)
    )


def reassemble_sides(flow: FlowStats) -> list[bytes]:
    """
    Reassemble what each side of a flow sent

    The two sides number their bytes independently of each other, so their
    segments cannot be put into one order
    """
    join = _join_segments if flow.protocol == "tcp" else _join_datagrams
    return [join(segments) for segments in flow.segments.values()]


def _join_segments(segments: list[Segment]) -> bytes:
    """
    Order TCP payloads by sequence number and drop bytes that were sent twice
    """
    first_seq = segments[0][0]
    ordered = sorted(
        (
            ((seq - first_seq + SEQ_HALF_RANGE) % SEQ_MODULUS,
             data) for seq, data in segments
        ),
        key = lambda segment: segment[0],
    )

    stream = bytearray()
    position = 0
    for offset, data in ordered:
        fresh = data[max(0, position - offset):]
        if fresh:
            stream += fresh
            position = offset + len(data)
    return bytes(stream)


def _join_datagrams(segments: list[Segment]) -> bytes:
    """
    Put UDP payloads on separate lines in the order they arrived
    """
    return b"\n".join(data for _, data in segments)
