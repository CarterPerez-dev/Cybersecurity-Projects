"""
©AngelaMos | 2026
test_exfiltration.py

Tests for finding data in DNS names and in payloads

ORDINARY_NAMES are names as clouds and company networks use them. Many have
parts that look random, and none may be reported. ENCODED_NAMES hold a small
table with an SSN, or the start of it, encoded in three ways and in one or
several labels. All have to be reported, without showing the data.

Tests:
  DnsExfilDetector - label and name length, entropy, hex, and TXT queries
  detect_base64_payload() - base64, hashes, and paths that are neither
  _extract_base_domain() - the last two labels of a name

Connects to:
  exfiltration.py, protocols.py - what is tested, and DnsQuery
"""

import base64
import hashlib
import random

import pytest

from dlp_scanner.network.exfiltration import (
    DnsExfilDetector,
    ExfilIndicator,
    _extract_base_domain,
    detect_base64_payload,
)
from dlp_scanner.network.protocols import DnsQuery


ORDINARY_NAMES = [
    "www.google.com",
    "shop-prod.cluster-cq7x2mzkd9ab.us-east-1.rds.amazonaws.com",
    "internal-frontend-alb-1839274650.eu-central-1.elb.amazonaws.com",
    "k8s-prod-ingressn-3f2a9c71d8-0b6e5d4c3a2f1e09.elb.us-east-1.amazonaws.com",
    "0A1B2C3D4E5F60718293A4B5C6D7E8F9.gr7.us-east-1.eks.amazonaws.com",
    "ec2-54-210-12-34.compute-1.amazonaws.com",
    "7c3e4a5b-12d4-4f6a-9b8c-0d1e2f3a4b5c.ods.opinsights.azure.com",
    "myapp-6d4b75cb6d-hwqmt.default.svc.cluster.local",
    "_kerberos._tcp.default-first-site-name._sites.dc._msdcs.corp.local",
    "_3639ac514e785e898d2646601fa951d5.corp.org",
    "customer-support-portal-staging-eu-west.internal.corp.org",
    "the-quick-brown-fox-jumps.over.the.lazy-dog.example.org",
    "b.a.9.8.7.6.5.0.4.0.0.0.3.0.0.0.2.0.0.0.1.0.0.0.0.0.0.0.1.2.3.4.ip6.arpa",
]
ENCODED_NAMES = {
    "base64": "bmFtZSxzc24KQW5uIExlZSw0NTYtNzgtOTAxMgo.evil.com",
    "base64 in short labels": "bmFtZSxzc24KQ.W5uIExlZSw0NT.YtNzgtOTAxMgo.evil.com",
    "base32": "nzqw2zjmonzw4csbnzxcatdfmuwdinjwfu3tqljzgayt.evil.com",
    "base32 in short labels":
    ("nzqw2zjmonzw4csb.nzxcatdfmuwdinjw.fu3tqljzgaytecq.evil.com"),
    "hex": "6e616d652c73736e0a416e6e204c65652c343536.evil.com",
    "hex in short labels": "6e616d65.2c73736e.0a416e6e.204c6565.2c343536.evil.com",
}


def _analyze(name: str) -> ExfilIndicator | None:
    """
    Look at one query with the default threshold
    """
    query = DnsQuery(name = name, query_type = "A", query_class = "1")
    return DnsExfilDetector().analyze_query(query, "10.0.0.1", "8.8.8.8")


class TestExtractBaseDomain:
    def test_simple_domain(self) -> None:
        assert (_extract_base_domain("www.example.com") == "example.com")

    def test_deep_subdomain(self) -> None:
        result = _extract_base_domain("a.b.c.example.com")
        assert result == "example.com"

    def test_trailing_dot(self) -> None:
        result = _extract_base_domain("www.example.com.")
        assert result == "example.com"

    def test_single_label(self) -> None:
        assert _extract_base_domain("localhost") == ("localhost")

    def test_two_labels(self) -> None:
        assert (_extract_base_domain("example.com") == "example.com")


class TestDnsExfilDetector:
    def test_normal_query_no_indicator(self) -> None:
        detector = DnsExfilDetector()
        query = DnsQuery(
            name = "www.google.com",
            query_type = "A",
            query_class = "1",
        )
        result = detector.analyze_query(query, "10.0.0.1", "8.8.8.8")
        assert result is None

    def test_long_label_detected(self) -> None:
        detector = DnsExfilDetector()
        long_label = "a" * 55
        query = DnsQuery(
            name = f"{long_label}.evil.com",
            query_type = "A",
            query_class = "1",
        )
        result = detector.analyze_query(query, "10.0.0.1", "1.2.3.4")
        assert result is not None
        assert (result.indicator_type == "dns_long_label")

    def test_high_entropy_subdomain(self) -> None:
        detector = DnsExfilDetector(entropy_threshold = 3.5)
        encoded = "aGVsbG8gd29ybGQgdGhpcw"
        query = DnsQuery(
            name = f"{encoded}.evil.com",
            query_type = "A",
            query_class = "1",
        )
        result = detector.analyze_query(query, "10.0.0.1", "1.2.3.4")
        assert result is not None
        assert (result.indicator_type == "dns_high_entropy")

    def test_long_qname_detected(self) -> None:
        detector = DnsExfilDetector()
        parts = ["abc"] * 40
        name = ".".join(parts) + ".evil.com"
        query = DnsQuery(
            name = name,
            query_type = "A",
            query_class = "1",
        )
        result = detector.analyze_query(query, "10.0.0.1", "1.2.3.4")
        assert result is not None
        assert (result.indicator_type == "dns_long_qname")

    def test_txt_volume_detection(self) -> None:
        detector = DnsExfilDetector()
        for _ in range(10):
            detector.analyze_query(
                DnsQuery(
                    name = "data.evil.com",
                    query_type = "TXT",
                    query_class = "1",
                ),
                "10.0.0.1",
                "1.2.3.4",
            )

        indicators = detector.check_txt_volume()
        assert len(indicators) > 0
        assert (indicators[0].indicator_type == "dns_txt_volume")

    @pytest.mark.parametrize(("txt", "other"), [(1, 0), (9, 0), (10, 990)])
    def test_few_or_rare_txt_queries_are_ordinary(self, txt: int, other: int) -> None:
        detector = DnsExfilDetector()
        for query_type in ["TXT"] * txt + ["A"] * other:
            query = DnsQuery("_acme-challenge.corp.org", query_type, "1")
            detector.analyze_query(query, "10.0.0.1", "8.8.8.8")
        assert detector.check_txt_volume() == []

    @pytest.mark.parametrize("name", ORDINARY_NAMES)
    def test_ordinary_names_are_not_reported(self, name: str) -> None:
        assert _analyze(name) is None

    @pytest.mark.parametrize("name", ORDINARY_NAMES)
    def test_letter_case_chosen_at_random_is_not_reported(self, name: str) -> None:
        cased = "".join(
            letter.upper() if position % 3 else letter.lower()
            for position, letter in enumerate(name)
        )
        assert _analyze(cased) is None

    @pytest.mark.parametrize("encoding", ENCODED_NAMES)
    def test_encoded_data_is_reported(self, encoding: str) -> None:
        indicator = _analyze(ENCODED_NAMES[encoding])
        assert indicator is not None
        assert indicator.indicator_type == "dns_high_entropy"
        assert indicator.redacted_evidence == "[REDACTED].evil.com"

    def test_data_that_is_not_text_is_reported(self) -> None:
        for seed in range(50):
            raw = random.Random(seed).randbytes(40).replace(b".", b"x")
            label = raw.decode("utf-8", errors = "surrogateescape")
            indicator = _analyze(f"{label}.evil.com")
            assert indicator is not None
            assert indicator.indicator_type == "dns_high_entropy"

    @pytest.mark.parametrize("encoding", ["utf-8", "latin-1"])
    def test_names_with_umlauts_are_not_reported(self, encoding: str) -> None:
        label = "druckerei-m\u00fcller-k\u00f6ln-gesch\u00e4ftsleitung"
        name = label.encode(encoding).decode("utf-8", errors = "surrogateescape")
        assert _analyze(f"{name}.corp.local") is None

    def test_threshold_does_not_decide_about_hex(self) -> None:
        indicator = _analyze(ENCODED_NAMES["hex"])
        assert indicator is not None
        assert "40 hex digits" in indicator.description

    def test_get_indicators_accumulates(
        self,
    ) -> None:
        detector = DnsExfilDetector()
        long_label = "x" * 55
        query = DnsQuery(
            name = f"{long_label}.evil.com",
            query_type = "A",
            query_class = "1",
        )
        detector.analyze_query(query, "10.0.0.1", "1.2.3.4")
        detector.analyze_query(query, "10.0.0.1", "1.2.3.4")

        indicators = detector.get_indicators()
        assert len(indicators) == 2

    def test_short_subdomain_no_entropy_check(
        self,
    ) -> None:
        detector = DnsExfilDetector(entropy_threshold = 3.0)
        query = DnsQuery(
            name = "example.com",
            query_type = "A",
            query_class = "1",
        )
        result = detector.analyze_query(query, "10.0.0.1", "8.8.8.8")
        assert result is None


class TestDetectBase64Payload:
    def test_base64_detected(self) -> None:
        payload = (b"data=" + b"A" * 50 + b"== end")
        indicators = detect_base64_payload(payload)
        assert len(indicators) > 0
        assert (indicators[0].indicator_type == "base64_payload")

    def test_hex_detected(self) -> None:
        payload = b"0x" + b"aabbccdd" * 10
        indicators = detect_base64_payload(payload)
        assert [i.indicator_type for i in indicators] == ["hex_payload"]

    @pytest.mark.parametrize("before", [b"digest=", b"0x", b"/v2/app/blobs/sha256/"])
    def test_hash_with_64_digits_is_reported_once(self, before: bytes) -> None:
        digits = hashlib.sha256(b"").hexdigest().encode()
        for payload in (before + digits, before + digits.upper()):
            indicators = detect_base64_payload(payload)
            assert [i.indicator_type for i in indicators] == ["hex_payload"]

    @pytest.mark.parametrize("before", [b"commit=", b"0x", b"/app/openexr/commit/"])
    def test_shorter_hash_is_not_a_payload(self, before: bytes) -> None:
        digits = hashlib.sha1(b"", usedforsecurity = False).hexdigest().encode()
        assert detect_base64_payload(before + digits) == []

    @pytest.mark.parametrize(
        "path",
        [
            "/api/v2/customers/identity/verification/status",
            "/api/v1/accounts/458334420/orders/63d1ceb146d8/items/9",
            "/66eab063c614790046e87eef/66f3c89500f8c53829f06098",
            "/WebPlatformForEmbedded/issues/1367/comments/latest",
            "/usr/share/doc/OpenSSL/examples/certificates/README",
        ],
    )
    def test_path_is_not_a_payload(self, path: str) -> None:
        assert detect_base64_payload(f"GET {path} HTTP/1.1".encode()) == []

    @pytest.mark.parametrize(
        "row",
        [
            "Ann Lee,456-78-9012,ann.lee@corp.org??>>\n",
            '{"name": "Ann", "ssn": "456-78-9012", "note": "???"}',
            "\x7fELF\x02\x01\x01" + "\0" * 40 + "\x3e\0\x01\0\0\0\xff\xff\xff\xff",
        ],
        ids = ["csv",
               "json",
               "binary"],
    )
    def test_slashes_do_not_hide_encoded_data(self, row: str) -> None:
        for offset in range(9):
            encoded = base64.b64encode((row * 5)[offset :].encode("latin-1"))
            assert b"/" in encoded
            indicators = detect_base64_payload(encoded)
            assert [i.indicator_type for i in indicators] == ["base64_payload"]

    def test_normal_text_no_detection(self) -> None:
        payload = b"Hello, this is normal text."
        indicators = detect_base64_payload(payload)
        assert len(indicators) == 0

    def test_short_base64_not_detected(self) -> None:
        payload = b"dGVzdA=="
        indicators = detect_base64_payload(payload)
        assert len(indicators) == 0

    def test_source_ip_preserved(self) -> None:
        payload = b"A" * 50
        indicators = detect_base64_payload(
            payload,
            src_ip = "10.0.0.1",
            dst_ip = "1.2.3.4",
        )
        assert len(indicators) > 0
        assert indicators[0].source_ip == "10.0.0.1"
        assert indicators[0].dest_ip == "1.2.3.4"
