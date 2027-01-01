"""
ⒸAngelaMos | 2026
test_analyzer.py

Tests for protocol identification and pcap analysis

Packets are built with Scapy, turned into bytes, and dissected again, so the
analyzer sees the same input as from a capture. The cases cover both IP
versions, IPv6 extension headers and fragments, packets that quote or carry
another packet, and frames without an IP header.

Tests:
  TestIdentifyProtocol - the protocol of IPv4, IPv6, and other frames
  TestExtractPacketInfo - addresses and ports next to the protocol
  TestExtractDnsInfo - queries and answers, and packets that only quote one
  TestAnalyzePcapFile - totals of dual-stack, IPv6-only, and snapped captures, unreadable files
  TestIsTruncated - capture files that end in the middle of a record

Connects to:
  analyzer.py - imports the functions under test
  constants.py - imports DefaultIPs
  exceptions.py - imports AnalysisError
  models.py - imports Protocol
  replay.py - imports ARP_WITHOUT_ADDRESSES and LINK
"""

import gzip

import pytest

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import GRE, ICMP, IP, TCP, UDP
from scapy.layers.inet6 import (
    ICMPv6DestUnreach,
    ICMPv6EchoRequest,
    IPv6,
    IPv6ExtHdrDestOpt,
    IPv6ExtHdrFragment,
    IPv6ExtHdrHopByHop,
)
from scapy.layers.l2 import ARP, CookedLinux, Ether
from scapy.utils import wrpcap, wrpcapng

from netanal.analyzer import (
    analyze_pcap_file,
    extract_dns_info,
    extract_packet_info,
    get_packet_summary,
    identify_protocol,
    is_truncated,
)
from netanal.constants import DefaultIPs
from netanal.exceptions import AnalysisError
from netanal.models import Protocol
from tests.replay import ARP_WITHOUT_ADDRESSES, LINK


V4 = IP(src = "10.0.0.1", dst = "10.0.0.2")
V6 = IPv6(src = "2001:db8::1", dst = "2001:db8::2")
DNS_QUERY = UDP(sport = 40000, dport = 53) / DNS(qd = DNSQR(qname = "example.com"))
ICMP_ERROR = V4 / ICMP(type = 3, code = 3) / V4 / DNS_QUERY
ICMPV6_ERROR = V6 / ICMPv6DestUnreach(code = 4) / V6 / DNS_QUERY
ETHERNET_IN_GRE = 0x6558


def captured(packet):
    """
    Dissect a packet from its bytes, the way a capture delivers it
    """
    return Ether(bytes(LINK / packet))


class TestIdentifyProtocol:
    """
    Tests for identify_protocol
    """
    @pytest.mark.parametrize("network", [V4, V6], ids = ["IPv4", "IPv6"])
    @pytest.mark.parametrize(
        ("transport",
         "expected"),
        [
            (TCP(dport = 80),
             Protocol.HTTP),
            (TCP(sport = 443,
                 dport = 50000),
             Protocol.HTTPS),
            (TCP(dport = 22),
             Protocol.TCP),
            (DNS_QUERY,
             Protocol.DNS),
            (UDP(sport = 123,
                 dport = 123),
             Protocol.UDP),
        ],
    )
    def test_same_for_both_ip_versions(self, network, transport, expected):
        """
        Verify the IP version does not change what a packet is
        """
        assert identify_protocol(captured(network / transport)) == expected

    def test_icmp(self):
        """
        Verify ICMP and ICMPv6 share one protocol
        """
        assert identify_protocol(captured(V4 / ICMP())) == Protocol.ICMP
        assert identify_protocol(captured(V6 / ICMPv6EchoRequest())) == Protocol.ICMP

    @pytest.mark.parametrize(
        "extensions",
        [
            IPv6ExtHdrHopByHop(),
            IPv6ExtHdrDestOpt() / IPv6ExtHdrFragment(m = 1),
            IPv6ExtHdrHopByHop() / IPv6ExtHdrDestOpt(),
        ],
        ids = ["hop-by-hop",
               "first fragment",
               "two options"],
    )
    def test_ipv6_extension_headers_are_followed(self, extensions):
        """
        Verify the protocol behind IPv6 extension headers is found
        """
        packet = captured(V6 / extensions / DNS_QUERY)

        assert identify_protocol(packet) == Protocol.DNS

    @pytest.mark.parametrize(
        "packet",
        [
            IP(src = "10.0.0.1",
               dst = "10.0.0.2",
               proto = 17,
               frag = 100),
            V6 / IPv6ExtHdrFragment(nh = 17,
                                    offset = 100),
        ],
        ids = ["IPv4",
               "IPv6"],
    )
    def test_later_fragment_keeps_its_protocol(self, packet):
        """
        Verify a fragment without a transport header is still UDP
        """
        info = extract_packet_info(captured(packet / (b"\x01\xbb" * 100)))

        assert info.protocol == Protocol.UDP
        assert info.src_port is None

    def test_frames_without_ip(self):
        """
        Verify ARP is recognized and anything else counts as OTHER
        """
        lldp = Ether(bytes(Ether(type = 0x88CC) / (b"\x00" * 46)))

        assert identify_protocol(captured(ARP())) == Protocol.ARP
        assert identify_protocol(lldp) == Protocol.OTHER

    def test_packets_that_were_never_on_a_wire(self):
        """
        Verify packets assembled in code are identified without dissection
        """
        assert identify_protocol(IP() / TCP(dport = 80)) == Protocol.HTTP
        assert identify_protocol(IP() / UDP() / DNS()) == Protocol.DNS


class TestExtractPacketInfo:
    """
    Tests for extract_packet_info
    """
    def test_ipv6_addresses_and_ports(self):
        """
        Verify IPv6 packets carry their addresses, ports, and size
        """
        packet = captured(V6 / TCP(sport = 50000, dport = 443) / (b"x" * 100))

        info = extract_packet_info(packet)

        assert (info.src_ip, info.dst_ip) == ("2001:db8::1", "2001:db8::2")
        assert (info.src_port, info.dst_port) == (50000, 443)
        assert info.size == 14 + 40 + 20 + 100

    @pytest.mark.parametrize(
        "error",
        [ICMP_ERROR,
         ICMPV6_ERROR],
        ids = ["ICMP",
               "ICMPv6"]
    )
    def test_icmp_error_is_not_the_packet_it_quotes(self, error):
        """
        Verify a port unreachable message is ICMP, not the DNS query inside it
        """
        info = extract_packet_info(captured(error))

        assert info.protocol == Protocol.ICMP
        assert info.src_port is None

    @pytest.mark.parametrize(
        "tunnel",
        [
            V4 / GRE() / IP(src = "192.168.9.9",
                            dst = "192.168.8.8"),
            V4 / IPv6(src = "fd00::9",
                      dst = "fd00::8"),
            V4 / IP(src = "192.168.9.9",
                    dst = "192.168.8.8"),
        ],
        ids = ["GRE",
               "IPv6 in IPv4",
               "IPv4 in IPv4"],
    )
    def test_tunnel_belongs_to_its_endpoints(self, tunnel):
        """
        Verify tunnelled traffic is counted for the hosts that exchange it
        """
        info = extract_packet_info(captured(tunnel / TCP(dport = 443)))

        assert info.protocol == Protocol.OTHER
        assert (info.src_ip, info.dst_ip) == ("10.0.0.1", "10.0.0.2")
        assert info.dst_port is None

    def test_ipv4_inside_ipv6_belongs_to_its_endpoints(self):
        """
        Verify the outer IPv6 addresses are used for an IPv4 packet inside
        """
        info = extract_packet_info(captured(V6 / V4 / TCP(dport = 443)))

        assert info.protocol == Protocol.OTHER
        assert (info.src_ip, info.dst_ip) == ("2001:db8::1", "2001:db8::2")

    @pytest.mark.parametrize(
        ("link",
         "source"),
        [
            (LINK,
             "02:00:00:00:00:01"),
            (CookedLinux(proto = 0x0800),
             None),
            (None,
             None),
        ],
        ids = ["Ethernet",
               "any interface",
               "raw IP"],
    )
    def test_mac_addresses_are_not_taken_from_inside_a_tunnel(self, link, source):
        """
        Verify an interface without Ethernet does not report the tunnelled frame's MACs
        """
        frame = Ether(src = "02:aa:aa:aa:aa:aa", dst = "02:bb:bb:bb:bb:bb") / V4 / TCP()
        packet = V4 / GRE(proto = ETHERNET_IN_GRE) / frame
        if link is not None:
            packet = link / packet

        info = extract_packet_info(type(packet)(bytes(packet)))

        assert info.src_ip == "10.0.0.1"
        assert info.src_mac == source

    def test_frame_without_ip_has_unknown_endpoints(self):
        """
        Verify a frame without addresses is kept with placeholders for them
        """
        info = extract_packet_info(Ether(bytes(Ether(type = 0x88CC) / (b"\x00" * 46))))

        assert (info.src_ip, info.dst_ip) == (DefaultIPs.UNKNOWN, DefaultIPs.UNKNOWN)
        assert info.size == 60

    def test_arp_addresses(self):
        """
        Verify an ARP request belongs to the two addresses it is about
        """
        info = extract_packet_info(captured(ARP(psrc = "10.0.0.1", pdst = "10.0.0.2")))

        assert (info.src_ip, info.dst_ip) == ("10.0.0.1", "10.0.0.2")

    def test_arp_without_ip_addresses(self):
        """
        Verify ARP for anything but IP is still ARP, between unknown endpoints
        """
        frame = Ether(ARP_WITHOUT_ADDRESSES)
        info = extract_packet_info(frame)

        assert info.protocol == Protocol.ARP
        assert (info.src_ip, info.dst_ip) == (DefaultIPs.UNKNOWN, DefaultIPs.UNKNOWN)
        assert "0.0.0.0 -> 0.0.0.0" in get_packet_summary(frame)


class TestExtractDnsInfo:
    """
    Tests for extract_dns_info
    """
    def test_query_and_response(self):
        """
        Verify a query has its name and a response its answers
        """
        answers = [
            DNSRR(rrname = "example.com",
                  rdata = "192.0.2.1"),
            DNSRR(rrname = "example.com",
                  rdata = "192.0.2.2"),
        ]
        response = UDP(sport = 53, dport = 40000) / DNS(qr = 1, an = answers)

        assert extract_dns_info(captured(V4 / DNS_QUERY)) == {
            "type": "query",
            "query_name": "example.com",
        }
        assert extract_dns_info(captured(V6 / response)) == {
            "type": "response",
            "answers": ["192.0.2.1",
                        "192.0.2.2"],
        }

    def test_name_that_is_not_text(self):
        """
        Verify the bytes a sender can put into a name do not raise an error
        """
        query = UDP(dport = 53) / DNS(qd = DNSQR(qname = b"caf\xe9.example"))

        assert extract_dns_info(captured(V4 / query)) == {
            "type": "query",
            "query_name": r"caf\xe9.example",
        }

    @pytest.mark.parametrize(
        "question",
        [b"",
         b"\x07exa"],
        ids = ["missing",
               "cut off"]
    )
    def test_query_without_a_readable_question(self, question):
        """
        Verify a query that announces a question it does not contain has no name
        """
        header = b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        query = captured(V4 / UDP(dport = 53) / (header + question))

        assert extract_dns_info(query) == {"type": "query"}

    @pytest.mark.parametrize(
        "packet",
        [
            ICMP_ERROR,
            ICMPV6_ERROR,
            V4 / GRE() / V4 / DNS_QUERY,
            V4 / TCP(dport = 443),
            ARP(),
        ],
        ids = ["ICMP error",
               "ICMPv6 error",
               "tunnel",
               "TCP",
               "ARP"],
    )
    def test_nothing_for_packets_that_are_not_dns(self, packet):
        """
        Verify the query that an error quotes or a tunnel carries is not reported
        """
        assert extract_dns_info(captured(packet)) is None


class TestAnalyzePcapFile:
    """
    Tests for analyze_pcap_file
    """
    def test_dual_stack_capture(self, tmp_path):
        """
        Verify IPv6 packets are counted next to IPv4 packets
        """
        v4 = LINK / V4 / TCP(dport = 443) / (b"x" * 96)
        v6 = LINK / V6 / TCP(dport = 443) / (b"x" * 1004)
        path = tmp_path / "dual.pcap"
        wrpcap(str(path), [v4, v6] * 50)

        packets = analyze_pcap_file(str(path))

        assert len(packets) == 100
        assert sum(packet.size for packet in packets) == 50 * (150 + 1078)

    def test_ipv6_only_capture(self, tmp_path):
        """
        Verify an IPv6-only capture is not reported as empty
        """
        path = tmp_path / "v6.pcap"
        wrpcap(str(path), [LINK / V6 / DNS_QUERY] * 20)

        packets = analyze_pcap_file(str(path))

        assert [packet.protocol for packet in packets] == [Protocol.DNS] * 20

    @pytest.mark.parametrize("write", [wrpcap, wrpcapng], ids = ["pcap", "pcapng"])
    def test_size_is_that_on_the_wire(self, tmp_path, write):
        """
        Verify packets cut off by a snap length count with their full size
        """
        frame = bytes(LINK / V4 / TCP(dport = 443) / (b"x" * 1446))
        packet = Ether(frame[: 96])
        packet.wirelen = len(frame)
        path = tmp_path / "snapped"
        write(str(path), [packet] * 10)

        packets = analyze_pcap_file(str(path))

        assert [packet.size for packet in packets] == [1500] * 10

    @pytest.mark.parametrize("content", [None, b"", b"no capture\n"])
    def test_unreadable_file(self, tmp_path, content):
        """
        Verify every unreadable file raises the same exception
        """
        path = tmp_path / "traffic.pcap"
        if content is not None:
            path.write_bytes(content)

        with pytest.raises(AnalysisError, match = r"traffic\.pcap"):
            analyze_pcap_file(str(path))


class TestIsTruncated:
    """
    Tests for is_truncated
    """
    @pytest.fixture(params = [wrpcap, wrpcapng], ids = ["pcap", "pcapng"])
    def capture(self, request, tmp_path):
        """
        Write a small capture in each file format and return its bytes
        """
        path = tmp_path / "whole"
        request.param(str(path), [LINK / V4 / DNS_QUERY] * 3)
        return path.read_bytes()

    def test_whole_file(self, capture, tmp_path):
        """
        Verify a complete capture is not reported, compressed or not
        """
        plain, packed = tmp_path / "plain", tmp_path / "packed"
        plain.write_bytes(capture)
        packed.write_bytes(gzip.compress(capture))

        assert not is_truncated(str(plain))
        assert not is_truncated(str(packed))

    def test_file_cut_anywhere_in_the_last_record(self, capture, tmp_path):
        """
        Verify a cut is noticed wherever it falls inside a record
        """
        path = tmp_path / "cut"
        record = len(bytes(LINK / V4 / DNS_QUERY))

        for missing in (1, 5, record, record + 1, record + 10):
            path.write_bytes(capture[:-missing])
            assert is_truncated(str(path)), missing

    def test_unreadable_block_length(self, tmp_path):
        """
        Verify a pcapng block that claims to be empty ends the check
        """
        path = tmp_path / "broken.pcapng"
        wrpcapng(str(path), [LINK / V4 / DNS_QUERY])
        with path.open("ab") as file:
            file.write(b"\x06\x00\x00\x00" + b"\x00" * 40)

        assert is_truncated(str(path))

    def test_compressed_file_cut_short(self, capture, tmp_path):
        """
        Verify a cut in the compressed data is noticed as well
        """
        path = tmp_path / "cut.gz"
        path.write_bytes(gzip.compress(capture)[:-20])

        assert is_truncated(str(path))

    def test_compressed_file_damaged_in_the_middle(self, capture, tmp_path):
        """
        Verify compressed data that cannot be read to its end counts as cut off
        """
        packed = bytearray(gzip.compress(capture))
        packed[40 : 70] = b"\xff" * 30
        path = tmp_path / "damaged.gz"
        path.write_bytes(packed)

        assert is_truncated(str(path))
