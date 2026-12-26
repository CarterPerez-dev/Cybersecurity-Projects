"""
ⒸAngelaMos | 2026
constants.py

Centralized constants and configuration values for network traffic analyzer

Groups all magic numbers and strings into named classes to avoid hardcoded
values scattered throughout the codebase. Covers ports, IP protocol numbers,
capture file layouts, byte units, chart sizing, protocol colors, and
platform-specific paths. All values use Final annotations.

Key exports:
  Ports - Standard port numbers (HTTP=80, HTTPS=443, DNS=53)
  IPProtocols - IP protocol numbers that identify what an IP packet carries
  PcapLayout - Magic numbers and record header fields of pcap files
  PcapngLayout - Magic numbers and block header fields of pcapng files
  GZIP_MAGIC - First bytes of a gzip-compressed file
  TimeConstants - Seconds per minute and hour for duration formatting
  ByteUnits - Byte conversion factor and size unit labels
  CaptureDefaults - Queue size, poll interval, and bandwidth sample interval
  OptionLimits - Smallest packet count, timeout, and number of top talkers
  PacketSocket - Linux packet socket options for drop counts and loopback
  ChartDefaults - DPI, font sizes, figure dimensions, and line style values
  ProtocolColors - Rich console colors and matplotlib hex colors per protocol
  DefaultIPs - Fallback IP for unknown packet endpoints
  PortRange - Valid port range boundaries (0-65535)
  NPCAP_MISSING - What to tell a Windows user without Npcap
  NpcapPaths - Windows DLL paths for Npcap installation checks

Connects to:
  main.py - imports CaptureDefaults, OptionLimits
  models.py - imports OptionLimits
  filters.py - imports PortRange, Ports
  analyzer.py - imports GZIP_MAGIC, DefaultIPs, IPProtocols, PcapLayout, PcapngLayout, Ports
  capture.py - imports NPCAP_MISSING, CaptureDefaults, NpcapPaths, PacketSocket
  statistics.py - imports CaptureDefaults
  output.py - imports ByteUnits, ProtocolColors, TimeConstants
  visualization.py - imports ByteUnits, ChartDefaults, ProtocolColors
"""

from enum import IntEnum
from typing import Final


class Ports(IntEnum):
    """
    Standard network port numbers for protocol identification
    """
    HTTP = 80
    HTTPS = 443
    DNS = 53


class IPProtocols(IntEnum):
    """
    Protocol numbers from the IPv4 protocol and IPv6 next header fields
    """
    ICMP = 1
    TCP = 6
    UDP = 17
    ICMPV6 = 58


GZIP_MAGIC: Final[bytes] = b"\x1f\x8b"


class PcapLayout:
    """
    Layout of pcap files, where a record header precedes each packet
    """
    LITTLE_ENDIAN_MAGICS: Final[tuple[bytes,
                                      ...]] = (
                                          b"\xd4\xc3\xb2\xa1",
                                          b"\x4d\x3c\xb2\xa1",
                                      )
    FILE_HEADER_SIZE: Final[int] = 24
    RECORD_HEADER_SIZE: Final[int] = 16
    PACKET_LENGTH: Final[slice] = slice(8, 12)


class PcapngLayout:
    """
    Layout of pcapng files, where every block states its own total length
    """
    MAGIC: Final[bytes] = b"\x0a\x0d\x0d\x0a"
    LITTLE_ENDIAN_MAGIC: Final[bytes] = b"\x4d\x3c\x2b\x1a"
    BLOCK_HEADER_SIZE: Final[int] = 12
    BLOCK_LENGTH: Final[slice] = slice(4, 8)


class TimeConstants:
    """
    Time-related constants for duration formatting
    """
    SECONDS_PER_MINUTE: Final[int] = 60
    SECONDS_PER_HOUR: Final[int] = 3600


class ByteUnits:
    """
    Byte unit conversion constants
    """
    BYTES_PER_KB: Final[float] = 1024.0
    UNITS: Final[tuple[str, ...]] = ("B", "KB", "MB", "GB", "TB", "PB")


class CaptureDefaults:
    """
    Default values for packet capture operations
    """
    QUEUE_SIZE: Final[int] = 10_000
    POLL_INTERVAL_SECONDS: Final[float] = 0.1
    BANDWIDTH_SAMPLE_INTERVAL_SECONDS: Final[float] = 1.0


class OptionLimits:
    """
    Smallest values for the numbers that a user can choose
    """
    MIN_PACKET_COUNT: Final[int] = 1
    MIN_TIMEOUT_SECONDS: Final[float] = CaptureDefaults.POLL_INTERVAL_SECONDS
    MIN_TOP_TALKERS: Final[int] = 1


class PacketSocket:
    """
    Linux packet socket options that Python's socket module does not name
    """
    LEVEL: Final[int] = 263
    STATISTICS: Final[int] = 6
    IGNORE_OUTGOING: Final[int] = 23
    STATISTICS_FORMAT: Final[str] = "II"


class ChartDefaults:
    """
    Default values for matplotlib chart generation
    """
    DPI: Final[int] = 150
    FONT_SIZE_SMALL: Final[int] = 9
    FONT_SIZE_MEDIUM: Final[int] = 11
    FONT_SIZE_LARGE: Final[int] = 14
    FIGSIZE_STANDARD: Final[tuple[int, int]] = (12, 6)
    FIGSIZE_TALL: Final[tuple[int, int]] = (12, 8)
    FIGSIZE_WIDE: Final[tuple[int, int]] = (14, 6)
    FIGSIZE_SQUARE: Final[tuple[int, int]] = (10, 8)
    LINE_WIDTH_THIN: Final[float] = 0.5
    LINE_WIDTH_NORMAL: Final[int] = 2
    MARKER_SIZE: Final[int] = 3
    BAR_HEIGHT: Final[float] = 0.4
    GRID_ALPHA: Final[float] = 0.3


class ProtocolColors:
    """
    Unified color scheme for both Rich console and matplotlib charts
    """
    RICH: Final[dict[str,
                     str]] = {
                         "TCP": "cyan",
                         "UDP": "green",
                         "ICMP": "yellow",
                         "DNS": "magenta",
                         "HTTP": "blue",
                         "HTTPS": "blue",
                         "ARP": "red",
                         "OTHER": "white",
                     }

    HEX: Final[dict[str,
                    str]] = {
                        "TCP": "#3498db",
                        "UDP": "#2ecc71",
                        "ICMP": "#f1c40f",
                        "DNS": "#9b59b6",
                        "HTTP": "#e74c3c",
                        "HTTPS": "#1abc9c",
                        "ARP": "#e67e22",
                        "OTHER": "#95a5a6",
                    }


class DefaultIPs:
    """
    Default IP address values
    """
    UNKNOWN: Final[str] = "0.0.0.0"


class PortRange:
    """
    Valid port number range for validation
    """
    MIN: Final[int] = 0
    MAX: Final[int] = 65535


NPCAP_MISSING: Final[str] = "Npcap is not installed (download from npcap.com)"


class NpcapPaths:
    """
    Windows Npcap installation paths for permission checking
    """
    SYSTEM32: Final[str] = r"C:\Windows\System32\Npcap\wpcap.dll"
    SYSWOW64: Final[str] = r"C:\Windows\SysWOW64\Npcap\wpcap.dll"


__all__ = [
    "GZIP_MAGIC",
    "NPCAP_MISSING",
    "ByteUnits",
    "CaptureDefaults",
    "ChartDefaults",
    "DefaultIPs",
    "IPProtocols",
    "NpcapPaths",
    "OptionLimits",
    "PacketSocket",
    "PcapLayout",
    "PcapngLayout",
    "PortRange",
    "Ports",
    "ProtocolColors",
    "TimeConstants",
]
