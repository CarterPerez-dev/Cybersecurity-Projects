"""
©AngelaMos | 2026
test_flow_tracker.py

Tests for FlowTracker and for putting streams together

Hypothesis cuts a stream into segments that overlap, repeat, and arrive in
any order, and the original bytes have to come out. Only some runs draw a
sequence number that wraps around to 0. test_network_scanner.py tests that
every time.

Tests:
  make_flow_key() - directions, ports, and protocols
  FlowTracker - counts and times of a flow, and looking it up
  reassemble_sides() - order, data sent twice, both sides, and UDP

Connects to:
  flow_tracker.py, pcap.py - all of these, and PacketInfo
"""

from itertools import pairwise

from hypothesis import given
from hypothesis import strategies as st

from dlp_scanner.network.flow_tracker import (
    FlowTracker,
    make_flow_key,
    reassemble_sides,
)
from dlp_scanner.network.pcap import PacketInfo


def _make_packet(
    *,
    src_ip: str = "192.168.1.1",
    dst_ip: str = "10.0.0.1",
    src_port: int = 12345,
    dst_port: int = 80,
    protocol: str = "tcp",
    payload: bytes = b"data",
    timestamp: float = 1.0,
    tcp_seq: int = 0,
) -> PacketInfo:
    """
    Helper to create a PacketInfo for testing
    """
    return PacketInfo(
        timestamp = timestamp,
        src_ip = src_ip,
        dst_ip = dst_ip,
        src_port = src_port,
        dst_port = dst_port,
        protocol = protocol,
        payload = payload,
        raw_length = len(payload) + 54,
        tcp_seq = tcp_seq,
    )


class TestMakeFlowKey:
    def test_bidirectional_key(self) -> None:
        pkt_fwd = _make_packet(
            src_ip = "192.168.1.1",
            dst_ip = "10.0.0.1",
            src_port = 12345,
            dst_port = 80,
        )
        pkt_rev = _make_packet(
            src_ip = "10.0.0.1",
            dst_ip = "192.168.1.1",
            src_port = 80,
            dst_port = 12345,
        )
        assert make_flow_key(pkt_fwd) == make_flow_key(pkt_rev)

    def test_different_ports_different_key(
        self,
    ) -> None:
        pkt1 = _make_packet(src_port = 1000)
        pkt2 = _make_packet(src_port = 2000)
        assert make_flow_key(pkt1) != make_flow_key(pkt2)

    def test_same_ports_over_tcp_and_udp_are_two_flows(self) -> None:
        tcp = _make_packet(protocol = "tcp")
        udp = _make_packet(protocol = "udp")
        assert make_flow_key(tcp) != make_flow_key(udp)


class TestFlowTracker:
    def test_add_single_packet(self) -> None:
        tracker = FlowTracker()
        pkt = _make_packet()
        tracker.add_packet(pkt)

        assert tracker.flow_count == 1
        flows = tracker.get_flows()
        assert flows[0].packet_count == 1
        assert flows[0].total_bytes == 4

    def test_add_multiple_packets_same_flow(
        self,
    ) -> None:
        tracker = FlowTracker()
        pkt1 = _make_packet(timestamp = 1.0)
        pkt2 = _make_packet(timestamp = 2.0)
        tracker.add_packet(pkt1)
        tracker.add_packet(pkt2)

        assert tracker.flow_count == 1
        flow = tracker.get_flows()[0]
        assert flow.packet_count == 2
        assert flow.total_bytes == 8
        assert flow.start_time == 1.0
        assert flow.end_time == 2.0

    def test_different_flows_tracked(self) -> None:
        tracker = FlowTracker()
        pkt1 = _make_packet(dst_port = 80)
        pkt2 = _make_packet(dst_port = 443)
        tracker.add_packet(pkt1)
        tracker.add_packet(pkt2)

        assert tracker.flow_count == 2

    def test_bidirectional_packets_same_flow(
        self,
    ) -> None:
        tracker = FlowTracker()
        pkt_out = _make_packet(
            src_ip = "192.168.1.1",
            dst_ip = "10.0.0.1",
        )
        pkt_in = _make_packet(
            src_ip = "10.0.0.1",
            dst_ip = "192.168.1.1",
            src_port = 80,
            dst_port = 12345,
        )
        tracker.add_packet(pkt_out)
        tracker.add_packet(pkt_in)

        assert tracker.flow_count == 1
        flow = tracker.get_flows()[0]
        assert flow.packet_count == 2

    def test_reassemble_stream_ordered(
        self,
    ) -> None:
        tracker = FlowTracker()
        pkt1 = _make_packet(
            payload = b"first",
            tcp_seq = 100,
            timestamp = 1.0,
        )
        pkt2 = _make_packet(
            payload = b"second",
            tcp_seq = 200,
            timestamp = 2.0,
        )
        pkt3 = _make_packet(
            payload = b"third",
            tcp_seq = 150,
            timestamp = 1.5,
        )
        tracker.add_packet(pkt1)
        tracker.add_packet(pkt2)
        tracker.add_packet(pkt3)

        streams = reassemble_sides(tracker.get_flows()[0])
        assert streams == [b"firstthirdsecond"]

    def test_reassemble_deduplicates_retransmits(
        self,
    ) -> None:
        tracker = FlowTracker()
        pkt1 = _make_packet(
            payload = b"data",
            tcp_seq = 100,
        )
        pkt2 = _make_packet(
            payload = b"data",
            tcp_seq = 100,
        )
        tracker.add_packet(pkt1)
        tracker.add_packet(pkt2)

        assert reassemble_sides(tracker.get_flows()[0]) == [b"data"]

    def test_each_side_is_reassembled_by_its_own_numbers(self) -> None:
        tracker = FlowTracker()
        for source, seq, payload in (
            ("client", 900, b"st"),
            ("server", 11, b"ply"),
            ("client", 895, b"reque"),
            ("server", 9, b"re"),
        ):
            outgoing = source == "client"
            tracker.add_packet(
                _make_packet(
                    src_ip = "192.168.1.1" if outgoing else "10.0.0.1",
                    dst_ip = "10.0.0.1" if outgoing else "192.168.1.1",
                    src_port = 12345 if outgoing else 80,
                    dst_port = 80 if outgoing else 12345,
                    payload = payload,
                    tcp_seq = seq,
                )
            )
        assert tracker.flow_count == 1
        assert reassemble_sides(tracker.get_flows()[0]) == [b"request", b"reply"]

    @given(st.data())
    def test_any_order_and_overlap_of_segments_gives_the_original_bytes(
        self,
        data: st.DataObject,
    ) -> None:
        original = bytes(range(60))
        start = data.draw(st.integers(0, 2**32 - 1))
        cuts = data.draw(st.sets(st.integers(1, 59), max_size = 6))
        edges = [0, *sorted(cuts), len(original)]
        pieces = [
            (max(0,
                 begin - data.draw(st.integers(0,
                                               5))),
             end) for begin, end in pairwise(edges)
        ]
        repeats = data.draw(st.lists(st.sampled_from(pieces), max_size = 3))
        tracker = FlowTracker()
        for begin, end in data.draw(st.permutations(pieces + repeats)):
            tracker.add_packet(
                _make_packet(
                    payload = original[begin : end],
                    tcp_seq = (start + begin) % 2**32,
                )
            )
        assert reassemble_sides(tracker.get_flows()[0]) == [original]

    def test_datagrams_keep_their_order_and_stay_apart(self) -> None:
        tracker = FlowTracker()
        for payload in (b"one", b"two", b"two"):
            tracker.add_packet(_make_packet(protocol = "udp", payload = payload))
        assert reassemble_sides(tracker.get_flows()[0]) == [b"one\ntwo\ntwo"]

    def test_get_flow_by_key(self) -> None:
        tracker = FlowTracker()
        pkt = _make_packet()
        tracker.add_packet(pkt)

        key = make_flow_key(pkt)
        flow = tracker.get_flow(key)
        assert flow is not None
        assert flow.packet_count == 1

    def test_get_flow_missing_key(self) -> None:
        tracker = FlowTracker()
        flow = tracker.get_flow(("1.1.1.1", "2.2.2.2", 0, 0, "tcp"))
        assert flow is None

    def test_empty_payload_not_stored(self) -> None:
        tracker = FlowTracker()
        pkt = _make_packet(payload = b"")
        tracker.add_packet(pkt)

        key = make_flow_key(pkt)
        flow = tracker.get_flow(key)
        assert flow is not None
        assert len(flow.segments) == 0
