"""
©AngelaMos | 2026
exfiltration.py

Finds data that leaves in DNS names or in encoded payloads

DnsExfilDetector checks a queried name for long labels, random looking
parts, its length, and hex digits, and reports the first sign it finds. It
also counts the TXT queries for each domain. A domain is always the last
two labels of a name, so all names below co.uk count as one domain.
detect_base64_payload() looks for base64 and hex in any payload.

Key exports:
  DnsExfilDetector - analyze_query() and check_txt_volume()
  detect_base64_payload() - encoded runs in the bytes of a packet
  ExfilIndicator - one sign of exfiltration, with redacted evidence

Connects to:
  network_scanner.py - runs the checks and reports the indicators
  entropy.py - shannon_entropy_str() measures the parts of a name
  protocols.py, redaction.py - DnsQuery and REDACTED_LABEL
"""

import re
from collections import defaultdict
from dataclasses import dataclass

import structlog

from dlp_scanner.constants import (
    DEFAULT_DNS_ENTROPY_THRESHOLD,
)
from dlp_scanner.detectors.entropy import (
    shannon_entropy_str,
)
from dlp_scanner.network.protocols import DnsQuery
from dlp_scanner.redaction import REDACTED_LABEL


log = structlog.get_logger()

DNS_LABEL_MAX_NORMAL: int = 50
DNS_QNAME_MAX_NORMAL: int = 100
DNS_HEX_DIGITS_MAX_NORMAL: int = 32
TXT_VOLUME_THRESHOLD: float = 0.05
TXT_VOLUME_MIN_QUERIES: int = 10

NAME_SEPARATOR = re.compile(r"[._-]")
HEX_PART = re.compile(r"[0-9A-Fa-f]{8,}")
ENCODED_PART = re.compile(r"[A-Za-z][0-9]|[0-9][A-Za-z]|[\udc80-\udcff]")
BASE64_PATTERN = re.compile(rb"[A-Za-z0-9+/]{40,}={0,2}")
HEX_NUMBER = re.compile(rb"(?=[A-Fa-f]*[0-9])(?:0x)?[0-9A-Fa-f]+")
HEX_PAYLOAD_MIN_LENGTH: int = 64
REPEATED_LETTER = re.compile(rb"([A-Za-z/])\1{3}")
CHANGE_OF_KIND = re.compile(
    rb"(?<=[a-z])(?=[A-Z0-9])|(?<=[A-Z])(?=[a-z0-9])|(?<=[0-9])(?=[A-Za-z])"
)
PATH_MAX_CHANGES: float = 0.25


@dataclass(frozen = True, slots = True)
class ExfilIndicator:
    """
    An indicator of potential data exfiltration

    The evidence can be the stolen data itself, and part of an encoded value
    still decodes. The redacted evidence is what a report may show
    """

    indicator_type: str
    description: str
    confidence: float
    source_ip: str
    dest_ip: str
    evidence: str
    redacted_evidence: str


class DnsExfilDetector:
    """
    Detects DNS-based data exfiltration patterns
    """
    def __init__(
        self,
        entropy_threshold: float = (DEFAULT_DNS_ENTROPY_THRESHOLD),
    ) -> None:
        self._entropy_threshold = entropy_threshold
        self._indicators: list[ExfilIndicator] = []
        self._domain_txt_counts: dict[str, int] = defaultdict(int)
        self._domain_total_counts: dict[str, int] = defaultdict(int)

    def analyze_query(
        self,
        query: DnsQuery,
        src_ip: str,
        dst_ip: str,
    ) -> ExfilIndicator | None:
        """
        Analyze a single DNS query for exfiltration
        """
        name = query.name
        domain = _extract_base_domain(name)

        self._domain_total_counts[domain] += 1
        if query.query_type == "TXT":
            self._domain_txt_counts[domain] += 1

        for check in (
                self._check_label_length,
                self._check_subdomain_entropy,
                self._check_qname_length,
                self._check_hex_digits,
        ):
            indicator = check(name, src_ip, dst_ip)
            if indicator is not None:
                self._indicators.append(indicator)
                return indicator

        return None

    def check_txt_volume(
        self,
    ) -> list[ExfilIndicator]:
        """
        Check for suspicious TXT query volume ratios

        Mail servers and certificate checks look up single TXT records, so a
        few of them say nothing
        """
        indicators: list[ExfilIndicator] = []

        for domain, txt_count in (self._domain_txt_counts.items()):
            if txt_count < TXT_VOLUME_MIN_QUERIES:
                continue

            total = self._domain_total_counts[domain]
            ratio = txt_count / total
            if ratio > TXT_VOLUME_THRESHOLD:
                counts = f"{txt_count} TXT / {total} total"
                indicator = ExfilIndicator(
                    indicator_type = "dns_txt_volume",
                    description = (
                        f"High TXT query ratio "
                        f"({ratio:.1%}) for "
                        f"{domain}"
                    ),
                    confidence = min(0.90,
                                     0.50 + ratio),
                    source_ip = "",
                    dest_ip = "",
                    evidence = counts,
                    redacted_evidence = counts,
                )
                indicators.append(indicator)

        self._indicators.extend(indicators)
        return indicators

    def get_indicators(
        self,
    ) -> list[ExfilIndicator]:
        """
        Return all collected exfiltration indicators
        """
        return list(self._indicators)

    def _check_label_length(
        self,
        name: str,
        src_ip: str,
        dst_ip: str,
    ) -> ExfilIndicator | None:
        """
        Flag suspiciously long DNS labels
        """
        for label in name.split("."):
            if len(label) > DNS_LABEL_MAX_NORMAL:
                return ExfilIndicator(
                    indicator_type = ("dns_long_label"),
                    description = (
                        f"DNS label length "
                        f"{len(label)} exceeds "
                        f"normal threshold"
                    ),
                    confidence = 0.75,
                    source_ip = src_ip,
                    dest_ip = dst_ip,
                    evidence = name,
                    redacted_evidence = _redact_name(name),
                )
        return None

    def _check_subdomain_entropy(
        self,
        name: str,
        src_ip: str,
        dst_ip: str,
    ) -> ExfilIndicator | None:
        """
        Flag high-entropy subdomains suggesting tunneling

        Only the parts are measured that mix letters and digits or are not even
        text. Encoded data nearly always is like that, while a long name made
        of words is not
        """
        encoded = "".join(
            part for part in _split_subdomain(name)
            if ENCODED_PART.search(part) and not HEX_PART.fullmatch(part)
        )
        entropy = shannon_entropy_str(encoded)
        if entropy > self._entropy_threshold:
            return ExfilIndicator(
                indicator_type = ("dns_high_entropy"),
                description = (
                    f"High subdomain entropy "
                    f"({entropy:.2f}) suggesting "
                    f"DNS tunneling"
                ),
                confidence = min(
                    0.95,
                    0.50 + (entropy - 3.0) * 0.15,
                ),
                source_ip = src_ip,
                dest_ip = dst_ip,
                evidence = name,
                redacted_evidence = _redact_name(name),
            )
        return None

    def _check_qname_length(
        self,
        name: str,
        src_ip: str,
        dst_ip: str,
    ) -> ExfilIndicator | None:
        """
        Flag excessively long QNAMEs
        """
        if len(name) > DNS_QNAME_MAX_NORMAL:
            return ExfilIndicator(
                indicator_type = "dns_long_qname",
                description = (
                    f"QNAME length {len(name)} "
                    f"exceeds normal threshold"
                ),
                confidence = 0.65,
                source_ip = src_ip,
                dest_ip = dst_ip,
                evidence = name,
                redacted_evidence = _redact_name(name),
            )
        return None

    def _check_hex_digits(
        self,
        name: str,
        src_ip: str,
        dst_ip: str,
    ) -> ExfilIndicator | None:
        """
        Flag subdomains with more hex digits than an MD5 hash or a UUID has

        Hex cannot exceed an entropy of 4.0, because it has 16 digits
        """
        hex_parts = filter(HEX_PART.fullmatch, _split_subdomain(name))
        digit_count = sum(map(len, hex_parts))
        if digit_count > DNS_HEX_DIGITS_MAX_NORMAL:
            return ExfilIndicator(
                indicator_type = "dns_high_entropy",
                description = (
                    f"{digit_count} hex digits in the subdomain "
                    f"suggesting DNS tunneling"
                ),
                confidence = 0.65,
                source_ip = src_ip,
                dest_ip = dst_ip,
                evidence = name,
                redacted_evidence = _redact_name(name),
            )
        return None


def detect_base64_payload(
    data: bytes,
    src_ip: str = "",
    dst_ip: str = "",
) -> list[ExfilIndicator]:
    """
    Detect base64 or hex-encoded data in payloads

    Hex numbers and paths are written with characters of base64 too. A number
    is reported if it is longer than most IDs, and a path is not
    """
    def report(encoding: str, content: bytes, confidence: float) -> ExfilIndicator:
        """
        Describe one encoded run, with its first 80 characters as evidence
        """
        return ExfilIndicator(
            indicator_type = f"{encoding.lower()}_payload",
            description = (
                f"{encoding}-encoded data ({len(content)} bytes) in network payload"
            ),
            confidence = confidence,
            source_ip = src_ip,
            dest_ip = dst_ip,
            evidence = content[: 80].decode("ascii"),
            redacted_evidence = REDACTED_LABEL,
        )

    indicators: list[ExfilIndicator] = []

    for m in BASE64_PATTERN.finditer(data):
        matched = m.group()
        parts = matched.split(b"/")
        others = [part for part in parts if not HEX_NUMBER.fullmatch(part)]

        if others and not _is_path(matched, others):
            indicators.append(report("Base64", matched, 0.55))
        indicators.extend(
            report("Hex",
                   part,
                   0.45)
            for part in parts
            if len(part) >= HEX_PAYLOAD_MIN_LENGTH and HEX_NUMBER.fullmatch(part)
        )

    return indicators


def _is_path(matched: bytes, parts: list[bytes]) -> bool:
    """
    Tell a path from base64 that contains slashes

    In base64, small letters, capitals and digits take turns all the time. The
    words of a path rarely change between them, and never repeat a letter as
    often as base64 does for a run of equal bytes
    """
    if b"/" not in matched or REPEATED_LETTER.search(matched):
        return False
    changes = sum(len(CHANGE_OF_KIND.findall(part)) for part in parts)
    return changes <= PATH_MAX_CHANGES * sum(map(len, parts))


def _extract_base_domain(name: str) -> str:
    """
    Take the last two labels of a QNAME as its domain
    """
    parts = name.rstrip(".").split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2 :])
    return name


def _split_subdomain(name: str) -> list[str]:
    """
    Split what stands before the last two labels into its words and codes
    """
    return NAME_SEPARATOR.split(".".join(name.split(".")[:-2]))


def _redact_name(name: str) -> str:
    """
    Hide a name except for its last two labels, or all of it if it has no more
    """
    domain = _extract_base_domain(name)
    if domain == name.rstrip("."):
        return REDACTED_LABEL
    return f"{REDACTED_LABEL}.{domain}"
