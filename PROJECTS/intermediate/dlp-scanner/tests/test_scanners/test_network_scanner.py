"""
©AngelaMos | 2026
test_network_scanner.py

Tests for scans of network captures

Nearly every test builds frames, saves them as a capture, and scans it. An
SSN has to be found even if it is split, sent twice, or compressed. A link
type that is not supported or a body that cannot be decompressed has to be
an error, while TLS is skipped without one.

Tests:
  Streams - directions, reassembly, HTTP messages, and link types
  Exfiltration - DNS names and encoded payloads, redaction, and settings
  High entropy - random data, but not TLS, SSH, or text

Connects to:
  engine.py, captures.py - ScanEngine, and the frames that it scans
  exfiltration.py, registry.py - a method of each is made to fail
"""

import base64
import gzip
import random
import struct
from collections.abc import Callable
from pathlib import Path

import dpkt
import pytest

from dlp_scanner.config import ScanConfig
from dlp_scanner.constants import RedactionStyle
from dlp_scanner.detectors.base import DetectorMatch
from dlp_scanner.detectors.registry import DetectorRegistry
from dlp_scanner.engine import ScanEngine
from dlp_scanner.models import Finding, ScanResult
from dlp_scanner.network.exfiltration import DnsExfilDetector
from tests.captures import (
    CLIENT,
    RESOLVER,
    SEQ_MODULUS,
    SERVER,
    dns_query,
    dns_response,
    http_chunks,
    http_request,
    http_response,
    tcp_frame,
    udp_frame,
    write_pcap,
)


SSN = "456-78-9012"
SSN_BODY = f'{{"name": "Ana", "ssn": "{SSN}"}}'
AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
API_KEY = "Zk3v9QmT7xLr2Wd8Bn5YcH1p"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456"
REDACTING_STYLES: list[RedactionStyle] = ["partial", "full"]


def _scan(
    path: Path,
    frames: list[bytes],
    config: ScanConfig | None = None,
) -> ScanResult:
    """
    Save frames as a capture and scan it
    """
    engine = ScanEngine(config or ScanConfig())
    return engine.scan_network(write_pcap(path / "capture.pcap", frames))


def _found(result: ScanResult, rule_id: str = "PII_SSN") -> list[Finding]:
    """
    Select the findings of one rule
    """
    return [finding for finding in result.findings if finding.rule_id == rule_id]


def _stream(payload: bytes, *, segment: int = 1400, **frame: object) -> list[bytes]:
    """
    Split a payload into TCP segments
    """
    return [
        tcp_frame(payload[i : i + segment],
                  seq = 1 + i,
                  **frame) for i in range(0, len(payload), segment)
    ]


def _tls_records(count: int, first_type: int = 0x17) -> bytes:
    """
    Build TLS records full of random bytes
    """
    rng = random.Random(7)
    types = [first_type, *[0x17] * (count - 1)]
    return b"".join(
        bytes([kind,
               3,
               3]) + (4000).to_bytes(2) + rng.randbytes(4000) for kind in types
    )


class TestEveryFlowIsScanned:
    @pytest.mark.parametrize(
        ("client",
         "server"),
        [
            ("10.0.0.5",
             "192.168.1.10"),
            ("192.168.1.10",
             "10.0.0.5"),
            ("192.168.1.10",
             "142.250.72.14"),
            ("10.0.0.5",
             "10.0.0.20"),
        ],
    )
    def test_whichever_address_speaks_first(
        self,
        tmp_path: Path,
        client: str,
        server: str,
    ) -> None:
        frame = tcp_frame(http_request(SSN_BODY), src = client, dst = server)
        assert len(_found(_scan(tmp_path, [frame]))) == 1

    def test_udp(self, tmp_path: Path) -> None:
        frame = udp_frame(
            f"<14>SSN {SSN}".encode(),
            src = "192.168.1.10",
            dst = "10.0.0.5",
        )
        assert len(_found(_scan(tmp_path, [frame]))) == 1

    def test_random_conversations(self, tmp_path: Path) -> None:
        rng = random.Random(3)
        frames: list[bytes] = []
        for _ in range(100):
            client, server = (
                ".".join(str(rng.randint(1, 223)) for _ in range(4)) for _ in range(2)
            )
            port = rng.randint(32768, 60999)
            frames += [
                tcp_frame(
                    http_request(SSN_BODY),
                    src = client,
                    dst = server,
                    sport = port,
                    seq = rng.getrandbits(32),
                ),
                tcp_frame(
                    http_response("ok"),
                    src = server,
                    dst = client,
                    sport = 80,
                    dport = port,
                    seq = rng.getrandbits(32),
                ),
            ]
        assert len(_found(_scan(tmp_path, frames))) == 100


class TestEveryKindOfCapture:
    def test_ipv6(self, tmp_path: Path) -> None:
        frame = tcp_frame(
            http_request(SSN_BODY),
            src = "2001:db8::5",
            dst = "2001:db8::1",
        )
        result = _scan(tmp_path, [frame])
        assert [finding.location.flow for finding in _found(result)] == [
            "[2001:db8::5]:40000 -> [2001:db8::1]:80"
        ]

    def test_all_interfaces_of_a_linux_host(self, tmp_path: Path) -> None:
        packet = tcp_frame(http_request(SSN_BODY))[14 :]
        cooked = b"\x08\x00" + bytes(18) + packet
        path = write_pcap(tmp_path / "any.pcap", [cooked], link_type = 276)
        result = ScanEngine(ScanConfig()).scan_network(path)
        assert len(_found(result)) == 1
        assert result.targets_scanned == 1
        assert result.errors == []

    def test_link_type_that_is_not_supported(self, tmp_path: Path) -> None:
        path = write_pcap(tmp_path / "wifi.pcap", [bytes(60)] * 5, link_type = 105)
        result = ScanEngine(ScanConfig()).scan_network(path)
        assert result.targets_scanned == 0
        assert result.errors == [
            f"Not fully scanned: {path} (link type 105 is not supported)"
        ]

    def test_packets_before_the_damage_are_scanned(self, tmp_path: Path) -> None:
        frames = [tcp_frame(http_request(SSN_BODY)), tcp_frame(b"x")]
        path = write_pcap(tmp_path / "cut.pcap", frames)
        content = Path(path).read_bytes()
        Path(path).write_bytes(content[:-len(frames[1]) - 6])
        result = ScanEngine(ScanConfig()).scan_network(path)
        assert len(_found(result)) == 1
        assert result.targets_scanned == 1
        assert result.errors == [f"Not fully scanned: {path} (damaged after frame 1)"]


class TestCompressedHttpBodies:
    @pytest.mark.parametrize(
        ("headers",
         "encode"),
        [
            ("",
             bytes),
            ("Content-Encoding: gzip\r\n",
             gzip.compress),
            ("Content-Encoding:\r\n gzip\r\n",
             gzip.compress),
            (
                "Transfer-Encoding: identity\r\nContent-Encoding: gzip\r\n",
                gzip.compress
            ),
            (
                "Transfer-Encoding: gzip, chunked\r\n",
                lambda body: http_chunks(gzip.compress(body)),
            ),
        ],
        ids = ["plain",
               "content",
               "folded header",
               "identity",
               "transfer"],
    )
    def test_response(
        self,
        tmp_path: Path,
        headers: str,
        encode: Callable[[bytes],
                         bytes],
    ) -> None:
        body = encode(SSN_BODY.encode())
        result = _scan(tmp_path, [tcp_frame(http_response(body, headers))])
        assert len(_found(result)) == 1
        assert result.errors == []

    @pytest.mark.parametrize(
        ("name",
         "encoding"),
        [("Content-Encoding",
          "br"),
         ("Transfer-Encoding",
          "br, chunked")],
    )
    def test_what_could_not_be_expanded_is_an_error(
        self,
        tmp_path: Path,
        name: str,
        encoding: str,
    ) -> None:
        headers = f"{name}: {encoding}\r\nSet-Cookie: ssn={SSN}\r\n"
        frame = tcp_frame(http_response(b"\x8b\x01\x80hi\x03", headers))
        result = _scan(tmp_path, [frame, tcp_frame(b"SSN " + SSN.encode(), sport = 9)])
        assert len(_found(result)) == 2
        assert result.errors == [
            f"Flow {CLIENT}:40000 -> {SERVER}:80 not fully scanned "
            f"({name} of the HTTP body is not supported)"
        ]


class TestSeveralMessagesOnOneConnection:
    ZIPPED = http_response(
        gzip.compress(SSN_BODY.encode()),
        "Content-Encoding: gzip\r\n",
    )

    @pytest.mark.parametrize("position", [0, 1, 2])
    def test_every_request_is_scanned(self, tmp_path: Path, position: int) -> None:
        bodies = ['{"ping": 1}'] * 3
        bodies[position] = SSN_BODY
        frames, seq = [], 1000
        for body in bodies:
            request = http_request(body)
            frames.append(tcp_frame(request, seq = seq))
            seq += len(request)
        result = _scan(tmp_path, frames)
        assert len(_found(result)) == 1
        assert result.errors == []

    @pytest.mark.parametrize(
        "before",
        [
            http_response("ok"),
            b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n",
            ZIPPED[-40 :],
        ],
        ids = ["answer",
               "answer to head",
               "end of an answer"],
    )
    def test_compressed_answer_behind_another_is_expanded(
        self,
        tmp_path: Path,
        before: bytes,
    ) -> None:
        result = _scan(tmp_path, _stream(before + self.ZIPPED))
        assert len(_found(result)) == 1
        assert result.errors == []

    def test_body_that_ends_with_the_connection_is_scanned(
        self,
        tmp_path: Path,
    ) -> None:
        answer = f"HTTP/1.0 200 OK\r\nServer: x\r\n\r\nSSN {SSN}".encode()
        assert len(_found(_scan(tmp_path, [tcp_frame(answer)]))) == 1

    def test_reason_is_given_once_for_many_unreadable_bodies(
        self,
        tmp_path: Path,
    ) -> None:
        unreadable = http_response(b"\x8b\x01\x80", "Content-Encoding: br\r\n")
        damaged = http_response(b"\x1f\x8b\x08\x00", "Content-Encoding: gzip\r\n")
        broken = http_response(b"not packed", "Content-Encoding: gzip\r\n")
        stream = (unreadable + broken) * 3 + damaged + self.ZIPPED
        result = _scan(tmp_path, _stream(stream))
        assert len(_found(result)) == 1
        assert result.errors == [
            f"Flow {CLIENT}:40000 -> {SERVER}:80 not fully scanned "
            f"(Content-Encoding of the HTTP body is not supported, "
            f"HTTP body could not be decompressed)"
        ]

    @pytest.mark.parametrize(
        "opening",
        [
            b"HTTP/1.1 200 Connection established\r\n\r\n",
            b"CONNECT corp.org:443 HTTP/1.1\r\nHost: corp.org:443\r\n\r\n",
        ],
        ids = ["proxy",
               "client"],
    )
    def test_tls_in_a_tunnel_is_not_read_as_text(
        self,
        tmp_path: Path,
        opening: bytes,
    ) -> None:
        record = b"\x17\x03\x03\x00\x0fSSN " + SSN.encode()
        result = _scan(tmp_path, [tcp_frame(opening + record * 2)])
        assert result.findings == []
        assert result.errors == []


class TestHttpHead:
    def test_address_of_a_request_is_scanned(self, tmp_path: Path) -> None:
        request = f"GET /staff?ssn={SSN}&page=2 HTTP/1.1\r\nHost: corp.org\r\n\r\n"
        result = _scan(tmp_path, [tcp_frame(request.encode())])
        assert len(_found(result)) == 1

    @pytest.mark.parametrize("name", ["X-Api-Key", "api-key", "X-Goog-Api-Key"])
    def test_name_of_a_header_tells_that_its_value_is_a_key(
        self,
        tmp_path: Path,
        name: str,
    ) -> None:
        request = http_request("{}", f"{name}: {API_KEY}\r\n")
        result = _scan(tmp_path, [tcp_frame(request)])
        assert [f.rule_id for f in result.findings] == ["CRED_GENERIC_API_KEY"]

    @pytest.mark.parametrize(
        "name",
        [
            "Authorization",
            "Proxy-Authorization",
            "Cookie",
            "Set-Cookie",
            "X-Auth-Token",
            "Private-Token",
            "X-Amz-Security-Token",
            "X-Client-Secret",
        ],
    )
    def test_headers_that_hold_credentials_are_scanned(
        self,
        tmp_path: Path,
        name: str,
    ) -> None:
        request = http_request("{}", f"{name}: {JWT}\r\n")
        result = _scan(tmp_path, [tcp_frame(request)])
        assert [f.rule_id for f in result.findings] == ["CRED_JWT"]

    def test_other_headers_are_left_out(self, tmp_path: Path) -> None:
        headers = "X-Forwarded-For: 203.0.113.7\r\nFrom: bob@corp.org\r\n"
        result = _scan(tmp_path, [tcp_frame(http_request("{}", headers))])
        assert result.findings == []

    def test_text_that_follows_a_header_like_a_part_of_it(self, tmp_path: Path) -> None:
        text = f"GET / HTTP/1.1\r\nHost: corp.org\r\n  staff: Ann, ssn {SSN}\r\n"
        result = _scan(tmp_path, [tcp_frame(text.encode())])
        assert len(_found(result)) == 1
        assert result.errors == []


class TestDnsLookups:
    def test_query_and_its_response_are_reported_once(self, tmp_path: Path) -> None:
        name = "a" * 55 + ".evil.com"
        frames = [
            udp_frame(dns_query(name),
                      dst = RESOLVER,
                      dport = 53),
            udp_frame(
                dns_response(name),
                src = RESOLVER,
                dst = CLIENT,
                sport = 53,
                dport = 5140,
            ),
        ]
        found = _found(_scan(tmp_path, frames), "NET_DNS_EXFIL_LONG_LABEL")
        assert [finding.location.packet for finding in found] == [1]

    def test_ordinary_lookups_are_not_reported(self, tmp_path: Path) -> None:
        lookups = [
            ("_acme-challenge.corp.org",
             dpkt.dns.DNS_TXT),
            (
                "shop-prod.cluster-cq7x2mzkd9ab.us-east-1.rds.amazonaws.com",
                dpkt.dns.DNS_A
            ),
        ]
        frames = [
            udp_frame(dns_query(*lookup),
                      dst = RESOLVER,
                      dport = 53) for lookup in lookups
        ]
        result = _scan(tmp_path, frames)
        assert result.targets_scanned == 2
        assert result.findings == []

    def test_data_sent_as_raw_bytes_is_reported(self, tmp_path: Path) -> None:
        raw = random.Random(3).randbytes(40).replace(b".", b"x")
        lookup = dns_query("x" * 40 + ".evil.com").replace(b"x" * 40, raw)
        frames = [
            udp_frame(lookup,
                      dst = RESOLVER,
                      dport = 53),
            tcp_frame(http_request(SSN_BODY)),
        ]
        result = _scan(tmp_path, frames)
        found = _found(result, "NET_DNS_EXFIL_HIGH_ENTROPY")
        assert [finding.redacted_snippet
                for finding in found] == ["[REDACTED].evil.com"]
        assert len(_found(result)) == 1
        assert result.errors == []

    def test_answer_with_raw_bytes_does_not_stop_the_scan(self, tmp_path: Path) -> None:
        text = b"\x08\x9f\xc3\x28\xa0\xa1\xff\x00\x01"
        record = b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 60, len(text)) + text
        answer = dns_response("a.corp.org", dpkt.dns.DNS_TXT)
        frames = [
            udp_frame(
                answer[: 6] + b"\x00\x01" + answer[8 :] + record,
                src = RESOLVER,
                dst = CLIENT,
                sport = 53,
                dport = 5140,
            ),
            tcp_frame(http_request(SSN_BODY)),
        ]
        result = _scan(tmp_path, frames)
        assert len(_found(result)) == 1
        assert result.targets_scanned == 2
        assert result.errors == []


class TestReassembly:
    @pytest.mark.parametrize(
        ("client_seq",
         "server_seq"),
        [(1000,
          9_000_000),
         (9_000_000,
          1000)],
    )
    @pytest.mark.parametrize(
        ("request_body",
         "response_body"),
        [(SSN_BODY,
          "ok"),
         ("{}",
          SSN_BODY)],
    )
    def test_both_directions_are_read_for_any_sequence_numbers(
        self,
        tmp_path: Path,
        client_seq: int,
        server_seq: int,
        request_body: str,
        response_body: str,
    ) -> None:
        frames = [
            tcp_frame(http_request(request_body),
                      seq = client_seq),
            tcp_frame(
                http_response(response_body),
                src = SERVER,
                dst = CLIENT,
                sport = 80,
                dport = 40000,
                seq = server_seq,
            ),
        ]
        assert len(_found(_scan(tmp_path, frames))) == 1

    @pytest.mark.parametrize("position", [0, 1, 2])
    def test_every_udp_datagram_is_read(self, tmp_path: Path, position: int) -> None:
        messages = [b"<14>app: started", b"<14>app: ready", b"<14>app: stopped"]
        messages[position] = f"<14>app: created SSN {SSN}".encode()
        result = _scan(tmp_path, [udp_frame(message) for message in messages])
        assert len(_found(result)) == 1

    def test_udp_replies_that_look_like_http_are_all_read(self, tmp_path: Path) -> None:
        replies = [http_response("first"), http_response(f"SSN {SSN}")]
        assert len(_found(_scan(tmp_path, [udp_frame(r) for r in replies]))) == 1

    def test_value_split_where_the_sequence_number_wraps(self, tmp_path: Path) -> None:
        text = f"plain text SSN {SSN} end".encode()
        cut = text.index(b"9012")
        frames = [
            tcp_frame(text[: cut],
                      dport = 9000,
                      seq = SEQ_MODULUS - cut),
            tcp_frame(text[cut :],
                      dport = 9000,
                      seq = 0),
        ]
        assert len(_found(_scan(tmp_path, frames))) == 1

    def test_datagrams_on_the_same_ports_do_not_end_up_in_a_tcp_stream(
        self,
        tmp_path: Path,
    ) -> None:
        text = f"plain text SSN {SSN} end".encode()
        cut = text.index(b"9012")
        frames = [
            udp_frame(b"hello",
                      sport = 40000,
                      dport = 9000),
            tcp_frame(text[: cut],
                      dport = 9000,
                      seq = 1),
            tcp_frame(text[cut :],
                      dport = 9000,
                      seq = 1 + cut),
        ]
        assert len(_found(_scan(tmp_path, frames))) == 1

    def test_segments_out_of_order_and_sent_twice(self, tmp_path: Path) -> None:
        text = f"plain text SSN {SSN} end".encode()
        spans = [(20, 30), (0, 10), (5, 22), (0, 10), (30, len(text))]
        frames = [
            tcp_frame(text[start : end],
                      dport = 9000,
                      seq = 100 + start) for start, end in spans
        ]
        assert len(_found(_scan(tmp_path, frames))) == 1


class TestUnusualStreams:
    @pytest.mark.parametrize(
        "headers",
        [
            "Set-Cookie: a=1\r\nSet-Cookie: b=2\r\n",
            "Content-Length: many\r\n",
            "Content-Length: 5\r\n",
            "Transfer-Encoding: identity\r\n",
            "Transfer-Encoding: chunked\r\n",
        ],
        ids = [
            "repeated-cookie",
            "bad-length",
            "two-lengths",
            "identity",
            "chunks-that-are-none",
        ],
    )
    def test_http_message_with_odd_headers_is_scanned(
        self,
        tmp_path: Path,
        headers: str,
    ) -> None:
        frame = tcp_frame(
            http_response(SSN_BODY,
                          headers),
            src = SERVER,
            dst = CLIENT,
            sport = 80,
            dport = 40000,
        )
        result = _scan(tmp_path, [frame])
        assert len(_found(result)) == 1
        assert result.errors == []

    def test_failure_in_one_packet_does_not_stop_the_others(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        def fail(*_: object) -> None:
            raise ValueError(SSN)

        monkeypatch.setattr(DnsExfilDetector, "analyze_query", fail)
        lookup = udp_frame(dns_query("a.corp.org"), dst = RESOLVER, dport = 53)
        result = _scan(tmp_path, [lookup, tcp_frame(http_request(SSN_BODY))])
        assert len(_found(result)) == 1
        assert result.targets_scanned == 2
        assert result.errors == ["Packet 1 not fully scanned (ValueError)"]

    def test_failure_in_one_stream_does_not_stop_the_others(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        detect = DetectorRegistry.detect

        def fail_on_replies(self: DetectorRegistry, text: str) -> list[DetectorMatch]:
            if "reply" in text:
                raise ValueError(text)
            return detect(self, text)

        monkeypatch.setattr(DetectorRegistry, "detect", fail_on_replies)
        frames = [
            tcp_frame(
                http_response(f"reply {SSN}"),
                src = SERVER,
                dst = CLIENT,
                sport = 80,
                dport = 40000,
            ),
            tcp_frame(http_request(SSN_BODY)),
            tcp_frame(http_request(SSN_BODY),
                      sport = 40001),
        ]
        result = _scan(tmp_path, frames)
        assert len(_found(result)) == 2
        assert result.targets_scanned == 3
        assert result.errors == [
            f"Flow {SERVER}:80 -> {CLIENT}:40000 not fully scanned (ValueError)"
        ]


class TestIndicatorsHideThePayload:
    @pytest.mark.parametrize("style", REDACTING_STYLES)
    @pytest.mark.parametrize(
        ("payload",
         "rule_id"),
        [
            (AWS_SECRET.encode(),
             "NET_ENCODED_BASE64"),
            (SSN_BODY.encode().hex().encode(),
             "NET_ENCODED_HEX"),
        ],
    )
    def test_encoded_payload(
        self,
        tmp_path: Path,
        style: RedactionStyle,
        payload: bytes,
        rule_id: str,
    ) -> None:
        config = ScanConfig()
        config.output.redaction_style = style
        result = _scan(tmp_path, [tcp_frame(b"data " + payload)], config)
        assert [f.redacted_snippet for f in _found(result, rule_id)] == ["[REDACTED]"]
        assert payload.decode()[-8 :] not in str(result)

    @pytest.mark.parametrize("style", REDACTING_STYLES)
    def test_basic_authentication(self, tmp_path: Path, style: RedactionStyle) -> None:
        credentials = base64.b64encode(b"svc-backup:Tr0ub4dor&3-correct-horse").decode()
        request = http_request("{}", f"Authorization: Basic {credentials}\r\n")
        config = ScanConfig()
        config.output.redaction_style = style
        result = _scan(tmp_path, [tcp_frame(request)], config)
        assert result.findings
        assert credentials[: 12] not in str(result)

    @pytest.mark.parametrize("style", REDACTING_STYLES)
    @pytest.mark.parametrize(
        ("name",
         "rule_id"),
        [
            ("a" * 55 + ".evil.com",
             "NET_DNS_EXFIL_LONG_LABEL"),
            ("Zk3v9QmT7xLr2Wd8Bn5YcH1pFj6sKg4u.evil.com",
             "NET_DNS_EXFIL_HIGH_ENTROPY"),
            ("deadbeef." * 11 + "evil.com",
             "NET_DNS_EXFIL_LONG_QNAME"),
        ],
    )
    def test_dns_names_show_only_the_registered_domain(
        self,
        tmp_path: Path,
        style: RedactionStyle,
        name: str,
        rule_id: str,
    ) -> None:
        config = ScanConfig()
        config.output.redaction_style = style
        frame = udp_frame(dns_query(name), dst = RESOLVER, sport = 5353, dport = 53)
        result = _scan(tmp_path, [frame], config)
        snippets = [f.redacted_snippet for f in _found(result, rule_id)]
        assert snippets == ["[REDACTED].evil.com"]
        assert name.removesuffix(".evil.com") not in str(result)

    def test_name_without_a_subdomain_is_hidden_completely(
        self,
        tmp_path: Path
    ) -> None:
        frame = udp_frame(dns_query("a" * 55 + ".com"), dst = RESOLVER, dport = 53)
        result = _scan(tmp_path, [frame])
        assert result.findings[0].redacted_snippet == "[REDACTED]"

    def test_no_redaction_shows_the_evidence(self, tmp_path: Path) -> None:
        config = ScanConfig()
        config.output.redaction_style = "none"
        result = _scan(tmp_path, [tcp_frame(b"data " + AWS_SECRET.encode())], config)
        assert _found(result, "NET_ENCODED_BASE64")[0].redacted_snippet == AWS_SECRET


class TestIndicatorsObeyTheConfiguration:
    @pytest.fixture
    def frames(self) -> list[bytes]:
        """
        Provide traffic that every kind of network rule reports
        """
        noise = random.Random(5).randbytes(20000)
        lookups = [
            udp_frame(
                dns_query("a" * 55 + ".evil.com",
                          dpkt.dns.DNS_TXT),
                dst = RESOLVER,
                dport = 53,
            )
        ] * 20
        return [
            tcp_frame(b"data " + AWS_SECRET.encode()),
            *lookups,
            *_stream(noise,
                     dport = 4444),
        ]

    @staticmethod
    def _network_rules(result: ScanResult) -> set[str]:
        """
        List the network rules that reported something
        """
        return {f.rule_id for f in result.findings if f.rule_id.startswith("NET_")}

    def test_all_are_reported_by_default(
        self,
        tmp_path: Path,
        frames: list[bytes],
    ) -> None:
        reported = self._network_rules(_scan(tmp_path, frames))
        assert reported == {
            "NET_ENCODED_BASE64",
            "NET_DNS_EXFIL_LONG_LABEL",
            "NET_DNS_EXFIL_TXT_VOLUME",
            "NET_HIGH_ENTROPY",
        }

    def test_disabled_rules(self, tmp_path: Path, frames: list[bytes]) -> None:
        config = ScanConfig()
        config.detection.disable_rules = ["NET_*"]
        assert self._network_rules(_scan(tmp_path, frames, config)) == set()

    def test_enabled_rules(self, tmp_path: Path, frames: list[bytes]) -> None:
        config = ScanConfig()
        config.detection.enable_rules = ["NET_DNS_*"]
        reported = self._network_rules(_scan(tmp_path, frames, config))
        assert reported == {"NET_DNS_EXFIL_LONG_LABEL", "NET_DNS_EXFIL_TXT_VOLUME"}

    def test_minimum_confidence(self, tmp_path: Path, frames: list[bytes]) -> None:
        config = ScanConfig()
        config.detection.min_confidence = 0.99
        assert self._network_rules(_scan(tmp_path, frames, config)) == set()

    def test_severity_threshold(self, tmp_path: Path, frames: list[bytes]) -> None:
        config = ScanConfig()
        config.detection.severity_threshold = "high"
        reported = self._network_rules(_scan(tmp_path, frames, config))
        assert "NET_DNS_EXFIL_LONG_LABEL" in reported
        assert "NET_ENCODED_BASE64" not in reported


class TestHighEntropyStreams:
    NOISE = random.Random(5).randbytes(64 * 1024)

    def test_random_bytes_are_reported(self, tmp_path: Path) -> None:
        found = _found(
            _scan(tmp_path,
                  _stream(self.NOISE,
                          dport = 4444)),
            "NET_HIGH_ENTROPY",
        )
        assert len(found) == 1
        assert "bytes" in found[0].redacted_snippet

    @pytest.mark.parametrize(
        ("threshold",
         "payload",
         "expected"),
        [
            (7.9,
             NOISE,
             0),
            (5.5,
             base64.b64encode(NOISE),
             1),
        ],
    )
    def test_configured_threshold_is_used(
        self,
        tmp_path: Path,
        threshold: float,
        payload: bytes,
        expected: int,
    ) -> None:
        config = ScanConfig()
        config.network.entropy_threshold = threshold
        result = _scan(tmp_path, _stream(payload, dport = 4444), config)
        assert len(_found(result, "NET_HIGH_ENTROPY")) == expected

    @pytest.mark.parametrize(
        "payload",
        [
            _tls_records(4),
            _tls_records(4,
                         first_type = 0x14),
            _tls_records(4)[1500 :],
            b"EHLO mail.corp.org\r\nSTARTTLS\r\n" + _tls_records(4),
            b"SSH-2.0-OpenSSH_9.6\r\n" + NOISE,
            b"plain text " * 2000,
        ],
        ids = ["tls",
               "tls-alert",
               "inside-a-tls-record",
               "starttls",
               "ssh",
               "text"],
    )
    def test_known_protocols_and_text_are_not_reported(
        self,
        tmp_path: Path,
        payload: bytes,
    ) -> None:
        result = _scan(tmp_path, _stream(payload, dport = 4444))
        assert _found(result, "NET_HIGH_ENTROPY") == []

    def test_udp_is_not_checked(self, tmp_path: Path) -> None:
        frames = [udp_frame(self.NOISE[i : i + 1200]) for i in range(0, 24000, 1200)]
        assert _found(_scan(tmp_path, frames), "NET_HIGH_ENTROPY") == []

    def test_files_are_not_checked(self, tmp_path: Path) -> None:
        config = ScanConfig()
        config.network.entropy_threshold = 1.0
        (tmp_path / "a.txt").write_text("The quick brown fox jumps over the dog. " * 40)
        assert ScanEngine(config).scan_files(str(tmp_path)).findings == []
