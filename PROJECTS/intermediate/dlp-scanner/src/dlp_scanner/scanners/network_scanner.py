"""
©AngelaMos | 2026
network_scanner.py

Scans the traffic in a PCAP or PCAPNG file

Every packet is checked for signs of exfiltration, DNS queries only on UDP
port 53, and added to its flow. After the last packet, the scanner puts
together what each side of a flow sent, and scans the HTTP messages and
the other text in it. TLS and SSH are skipped, and a TCP stream that it
does not recognize is also checked for high entropy. A packet or flow
that cannot be read does not stop the others.

Key exports:
  NetworkScanner - scan() for one capture
  EXFIL_RULE_MAP - rule ID and name for each kind of indicator

Connects to:
  engine.py - creates the scanner
  pcap.py, flow_tracker.py, protocols.py - packets, streams, and messages
  exfiltration.py, entropy.py - signs of exfiltration and high entropy
  registry.py, scoring.py - find the matches and build the findings
"""

import re
from datetime import datetime, UTC
from pathlib import Path

from dlp_scanner.compliance import (
    get_remediation_for_rule,
    score_to_severity,
)
from dlp_scanner.config import ScanConfig
from dlp_scanner.constants import RedactionStyle, Severity
from dlp_scanner.detectors.entropy import EntropyDetector
from dlp_scanner.detectors.registry import DetectorRegistry
from dlp_scanner.errors import ExtractionError, describe_failure, record_error
from dlp_scanner.models import (
    Finding,
    Location,
    ScanResult,
)
from dlp_scanner.network.exfiltration import (
    DnsExfilDetector,
    ExfilIndicator,
    detect_base64_payload,
)
from dlp_scanner.network.flow_tracker import (
    FlowTracker,
    describe_direction,
    reassemble_sides,
)
from dlp_scanner.network.pcap import PacketInfo, read_pcap
from dlp_scanner.network.protocols import (
    DNS_PORT,
    HttpMessage,
    contains_tls,
    identify_protocol,
    parse_dns,
    split_http,
)
from dlp_scanner.scoring import ReportPolicy, matches_to_findings


ENCRYPTED_PROTOCOLS: frozenset[str] = frozenset({"ssh", "tls"})
CREDENTIAL_HEADER = re.compile(r"auth|cookie|key|password|secret|token")

EXFIL_RULE_MAP: dict[str,
                     tuple[str,
                           str]] = {
                               "dns_long_label": (
                                   "NET_DNS_EXFIL_LONG_LABEL",
                                   "DNS Exfiltration: Long Label",
                               ),
                               "dns_high_entropy": (
                                   "NET_DNS_EXFIL_HIGH_ENTROPY",
                                   "DNS Exfiltration: High Entropy Subdomain",
                               ),
                               "dns_long_qname": (
                                   "NET_DNS_EXFIL_LONG_QNAME",
                                   "DNS Exfiltration: Long QNAME",
                               ),
                               "dns_txt_volume": (
                                   "NET_DNS_EXFIL_TXT_VOLUME",
                                   "DNS Exfiltration: High TXT Volume",
                               ),
                               "base64_payload": (
                                   "NET_ENCODED_BASE64",
                                   "Encoded Payload: Base64",
                               ),
                               "hex_payload": (
                                   "NET_ENCODED_HEX",
                                   "Encoded Payload: Hex",
                               ),
                           }


class NetworkScanner:
    """
    Scans network capture files for sensitive data in transit
    """
    def __init__(
        self,
        config: ScanConfig,
        registry: DetectorRegistry,
    ) -> None:
        self._net_config = config.network
        self._policy = ReportPolicy.from_config(config)
        self._registry = registry
        self._entropy_detector = EntropyDetector(
            threshold = config.network.entropy_threshold,
        )

    def scan(self, target: str) -> ScanResult:
        """
        Scan a PCAP file for sensitive data in payloads
        """
        result = ScanResult()
        target_path = Path(target)

        if target_path.exists():
            self._scan_pcap(target_path, result)
        else:
            record_error(result, f"PCAP file not found: {target}")

        result.scan_completed_at = datetime.now(UTC)
        return result

    def _scan_pcap(
        self,
        path: Path,
        result: ScanResult,
    ) -> None:
        """
        Read packets, reassemble flows, and run detection

        A capture that cannot be read to its end is scanned as far as it goes
        """
        tracker = FlowTracker()
        dns_detector = DnsExfilDetector(
            entropy_threshold = (self._net_config.dns_label_entropy_threshold),
        )

        try:
            for packet in read_pcap(path, self._net_config.max_packets):
                result.targets_scanned += 1
                tracker.add_packet(packet)
                try:
                    self._check_packet(packet, path, dns_detector, result)
                except Exception as exc:
                    reason = describe_failure(exc)
                    record_error(
                        result,
                        f"Packet {packet.number} not fully scanned ({reason})",
                    )
        except Exception as exc:
            reason = describe_failure(exc)
            record_error(result, f"Not fully scanned: {path} ({reason})")

        capture = Location(source_type = "network", uri = str(path))
        self._report_indicators(dns_detector.check_txt_volume(), capture, result)
        self._scan_reassembled_flows(tracker, path, result)

    def _check_packet(
        self,
        packet: PacketInfo,
        path: Path,
        dns_detector: DnsExfilDetector,
        result: ScanResult,
    ) -> None:
        """
        Look for signs of exfiltration in a single packet
        """
        indicators: list[ExfilIndicator] = []
        if packet.protocol == "udp" and DNS_PORT in (packet.src_port, packet.dst_port):
            indicators += _check_dns(packet, dns_detector)
        indicators += detect_base64_payload(
            packet.payload,
            src_ip = packet.src_ip,
            dst_ip = packet.dst_ip,
        )
        if not indicators:
            return

        location = Location(
            source_type = "network",
            uri = str(path),
            packet = packet.number,
            flow = describe_direction(
                (packet.src_ip,
                 packet.src_port),
                (packet.dst_ip,
                 packet.dst_port),
            ),
        )
        self._report_indicators(indicators, location, result)

    def _report_indicators(
        self,
        indicators: list[ExfilIndicator],
        location: Location,
        result: ScanResult,
    ) -> None:
        """
        Report exfiltration indicators under the same settings as matches
        """
        for indicator in indicators:
            finding = _indicator_to_finding(
                indicator,
                location,
                self._policy.redaction_style,
            )
            self._report(finding, result)

    def _report(self, finding: Finding, result: ScanResult) -> None:
        """
        Keep a finding if its rule is enabled and it clears the report floors
        """
        if self._registry.is_enabled(finding.rule_id) and self._policy.reports(
                finding.confidence,
                finding.severity,
        ):
            result.findings.append(finding)

    def _scan_reassembled_flows(
        self,
        tracker: FlowTracker,
        path: Path,
        result: ScanResult,
    ) -> None:
        """
        Reassemble both sides of every flow and scan them for sensitive data
        """
        for flow in tracker.get_flows():
            streams = reassemble_sides(flow)
            for sender, stream in zip(flow.segments, streams, strict = True):
                direction = flow.describe_from(sender)
                location = Location(
                    source_type = "network",
                    uri = str(path),
                    flow = direction,
                )
                try:
                    self._scan_stream(stream, flow.protocol, location, result)
                except Exception as exc:
                    reason = describe_failure(exc)
                    record_error(
                        result,
                        f"Flow {direction} not fully scanned ({reason})",
                    )

    def _scan_stream(
        self,
        stream: bytes,
        transport: str,
        location: Location,
        result: ScanResult,
    ) -> None:
        """
        Scan what one side of a flow sent, and raise if an HTTP body is unreadable
        """
        if transport == "udp":
            self._scan_payload(stream, location, result)
            return

        protocol = identify_protocol(stream)
        if protocol in ENCRYPTED_PROTOCOLS:
            return
        if protocol == "unknown" and not contains_tls(stream):
            self._check_entropy(stream, location, result)

        gaps: list[str] = []
        for part in split_http(stream):
            if isinstance(part, HttpMessage):
                gaps.append(part.gap)
            elif identify_protocol(part) in ENCRYPTED_PROTOCOLS:
                continue
            self._scan_payload(part, location, result)

        if reasons := ", ".join(dict.fromkeys(filter(None, gaps))):
            raise ExtractionError(reasons)

    def _scan_payload(
        self,
        payload: HttpMessage | bytes,
        location: Location,
        result: ScanResult,
    ) -> None:
        """
        Run detection on the text of a payload
        """
        if isinstance(payload, HttpMessage):
            text = _extract_http_text(payload)
        else:
            text = payload.decode("utf-8", errors = "replace")
        findings = matches_to_findings(
            self._registry.detect(text),
            text,
            location,
            self._policy,
        )
        result.findings.extend(findings)

    def _check_entropy(
        self,
        stream: bytes,
        location: Location,
        result: ScanResult,
    ) -> None:
        """
        Report the parts of an unrecognized stream that look encrypted
        """
        for match in self._entropy_detector.detect(stream):
            finding = Finding(
                rule_id = match.rule_id,
                rule_name = match.rule_name,
                severity = score_to_severity(match.score),
                confidence = match.score,
                location = location,
                redacted_snippet = match.matched_text,
                remediation = get_remediation_for_rule(match.rule_id),
            )
            self._report(finding, result)


def _check_dns(
    packet: PacketInfo,
    dns_detector: DnsExfilDetector,
) -> list[ExfilIndicator]:
    """
    Check the names in a DNS query for exfiltration patterns

    A response repeats the names, so it is not checked again
    """
    record = parse_dns(packet.payload)
    if record is None or record.is_response:
        return []

    indicators = [
        dns_detector.analyze_query(query,
                                   packet.src_ip,
                                   packet.dst_ip) for query in record.queries
    ]
    return [indicator for indicator in indicators if indicator is not None]


def _extract_http_text(message: HttpMessage) -> str:
    """
    Extract scannable text from an HTTP message

    A header keeps its name, which can be all that tells what its value is. One
    with several lines may be something else, so it is not left out
    """
    headers = [
        f"{name}: {value}" for name, value in message.headers.items()
        if CREDENTIAL_HEADER.search(name) or "\n" in value
    ]
    return "\n".join([message.uri, *headers, message.body])


def _indicator_to_finding(
    indicator: ExfilIndicator,
    location: Location,
    redaction_style: RedactionStyle,
) -> Finding:
    """
    Convert an exfiltration indicator to a Finding
    """
    rule_id, rule_name = EXFIL_RULE_MAP.get(
        indicator.indicator_type,
        ("NET_EXFIL_UNKNOWN", "Network Exfiltration Indicator"),
    )

    severity: Severity = "high" if indicator.confidence >= 0.70 else "medium"
    evidence = (
        indicator.evidence if redaction_style == "none" else indicator.redacted_evidence
    )

    return Finding(
        rule_id = rule_id,
        rule_name = rule_name,
        severity = severity,
        confidence = indicator.confidence,
        location = location,
        redacted_snippet = evidence[: 120],
        compliance_frameworks = [],
        remediation = indicator.description,
    )
