"""
ⒸAngelaMos | 2026
export.py

Export capture data to CSV and JSON formats

Serializes CaptureStatistics and PacketInfo to disk. JSON export is
selective: ExportOptions flags control whether statistics, packets, endpoints,
and conversations are included. Separate CSV helpers write endpoint stats and
protocol summaries as standalone files. load_from_json() reconstructs
everything that a JSON export contains, and refuses a file that is not a JSON
object or has a known part it cannot rebuild. A part that is missing or has an
unknown name is no error, so the output of analyze --json loads as (None, []).

Key exports:
  statistics_to_dict() - Converts CaptureStatistics to a JSON-serializable dict
  packet_to_dict() - Converts PacketInfo to a JSON-serializable dict
  export_to_json() - Writes statistics and optionally packets to a JSON file
  export_to_csv() - Writes packet rows to a CSV file
  export_endpoints_csv() - Writes per-endpoint stats to a CSV file
  export_protocol_summary_csv() - Writes protocol distribution to a CSV file
  check_export_path() - Finds out whether a file can be written, and leaves everything as it was
  load_from_json() - Reads a JSON export and reconstructs CaptureStatistics and packets

Connects to:
  models.py - imports CaptureStatistics and the classes it consists of, ExportOptions, PacketInfo
  exceptions.py - raises ExportError for files that cannot be written or read back
  main.py - calls export_to_json() and export_to_csv() from the export and capture commands, check_export_path() before a capture
"""

import csv
import json
from collections.abc import Generator
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Any, Literal, TextIO

from netanal.exceptions import ExportError, describe
from netanal.models import (
    BandwidthSample,
    CaptureStatistics,
    ConversationStats,
    EndpointStats,
    ExportOptions,
    PacketInfo,
    Protocol,
)


@contextmanager
def _open_export(
    filepath: Path,
    mode: Literal["w",
                  "a"] = "w",
    newline: str | None = None,
) -> Generator[TextIO]:
    """
    Open an export file, and raise ExportError if it cannot be written in full
    """
    try:
        with filepath.open(mode, newline = newline, encoding = "utf-8") as f:
            yield f
    except OSError as e:
        raise ExportError(f"Cannot write {filepath}: {describe(e)}") from e


def check_export_path(filepath: Path) -> None:
    """
    Raise ExportError if a file cannot be written, and leave everything as it was
    """
    if filepath.is_fifo():
        return

    is_new = not filepath.exists()
    with _open_export(filepath, mode = "a"):
        pass
    if is_new:
        with suppress(OSError):
            filepath.resolve().unlink()


def statistics_to_dict(stats: CaptureStatistics) -> dict[str, Any]:
    """
    Convert CaptureStatistics to JSON-serializable dictionary
    """
    protocol_dist = {
        proto.value: count
        for proto, count in stats.protocol_distribution.items()
    }

    protocol_bytes = {
        proto.value: count
        for proto, count in stats.protocol_bytes.items()
    }

    endpoints = [
        {
            "ip_address": e.ip_address,
            "packets_sent": e.packets_sent,
            "packets_received": e.packets_received,
            "bytes_sent": e.bytes_sent,
            "bytes_received": e.bytes_received,
            "total_bytes": e.total_bytes,
        } for e in stats.endpoints.values()
    ]

    conversations = [
        {
            "endpoint_a": c.endpoint_a,
            "endpoint_b": c.endpoint_b,
            "packets": c.packets,
            "bytes_total": c.bytes_total,
        } for c in stats.conversations.values()
    ]

    bandwidth_samples = [
        {
            "timestamp": s.timestamp,
            "bytes_per_second": s.bytes_per_second,
            "packets_per_second": s.packets_per_second,
        } for s in stats.bandwidth_samples
    ]

    return {
        "start_time": stats.start_time,
        "end_time": stats.end_time,
        "duration_seconds": stats.duration_seconds,
        "total_packets": stats.total_packets,
        "total_bytes": stats.total_bytes,
        "dropped_packets": stats.dropped_packets,
        "average_bandwidth": stats.average_bandwidth,
        "protocol_distribution": protocol_dist,
        "protocol_bytes": protocol_bytes,
        "endpoints": endpoints,
        "conversations": conversations,
        "bandwidth_samples": bandwidth_samples,
    }


def packet_to_dict(packet: PacketInfo) -> dict[str, Any]:
    """
    Convert PacketInfo to JSON-serializable dictionary
    """
    return {
        "timestamp": packet.timestamp,
        "src_ip": packet.src_ip,
        "dst_ip": packet.dst_ip,
        "protocol": packet.protocol.value,
        "size": packet.size,
        "src_port": packet.src_port,
        "dst_port": packet.dst_port,
        "src_mac": packet.src_mac,
        "dst_mac": packet.dst_mac,
    }


def export_to_json(
    stats: CaptureStatistics,
    filepath: Path,
    packets: list[PacketInfo] | None = None,
    options: ExportOptions | None = None,
) -> None:
    """
    Export capture data to JSON file
    """
    if options is None:
        options = ExportOptions()

    data: dict[str, Any] = {}

    if options.include_statistics:
        stats_dict = statistics_to_dict(stats)
        if not options.include_endpoints:
            stats_dict.pop("endpoints", None)
        if not options.include_conversations:
            stats_dict.pop("conversations", None)
        data["statistics"] = stats_dict

    if options.include_packets and packets:
        data["packets"] = [packet_to_dict(p) for p in packets]

    indent = 2 if options.pretty_print else None

    with _open_export(filepath) as f:
        json.dump(data, f, indent = indent)


def export_to_csv(
    stats: CaptureStatistics,
    filepath: Path,
    packets: list[PacketInfo] | None = None,
) -> None:
    """
    Export packet data to CSV file
    """
    fieldnames = [
        "timestamp",
        "src_ip",
        "dst_ip",
        "protocol",
        "size",
        "src_port",
        "dst_port",
        "src_mac",
        "dst_mac",
    ]

    with _open_export(filepath, newline = "") as f:
        writer = csv.DictWriter(f, fieldnames = fieldnames)
        writer.writeheader()

        if packets:
            for packet in packets:
                writer.writerow(packet_to_dict(packet))


def export_endpoints_csv(stats: CaptureStatistics, filepath: Path) -> None:
    """
    Export endpoint statistics to CSV file
    """
    fieldnames = [
        "ip_address",
        "packets_sent",
        "packets_received",
        "bytes_sent",
        "bytes_received",
        "total_packets",
        "total_bytes",
    ]

    with _open_export(filepath, newline = "") as f:
        writer = csv.DictWriter(f, fieldnames = fieldnames)
        writer.writeheader()

        for endpoint in stats.endpoints.values():
            writer.writerow(
                {
                    "ip_address": endpoint.ip_address,
                    "packets_sent": endpoint.packets_sent,
                    "packets_received": endpoint.packets_received,
                    "bytes_sent": endpoint.bytes_sent,
                    "bytes_received": endpoint.bytes_received,
                    "total_packets": endpoint.total_packets,
                    "total_bytes": endpoint.total_bytes,
                }
            )


def export_protocol_summary_csv(stats: CaptureStatistics, filepath: Path) -> None:
    """
    Export protocol distribution to CSV file
    """
    fieldnames = ["protocol", "packets", "bytes", "percentage"]
    percentages = stats.get_protocol_percentages()

    with _open_export(filepath, newline = "") as f:
        writer = csv.DictWriter(f, fieldnames = fieldnames)
        writer.writeheader()

        for protocol, count in stats.protocol_distribution.items():
            writer.writerow(
                {
                    "protocol": protocol.value,
                    "packets": count,
                    "bytes": stats.protocol_bytes.get(protocol,
                                                      0),
                    "percentage": f"{percentages.get(protocol, 0.0):.2f}",
                }
            )


def _statistics_from_dict(data: dict[str, Any]) -> CaptureStatistics:
    """
    Rebuild CaptureStatistics, with its defaults for what the export left out
    """
    totals = (
        "start_time",
        "end_time",
        "total_packets",
        "total_bytes",
        "dropped_packets",
    )
    stats = CaptureStatistics(**{name: data[name] for name in totals if name in data})

    for name, count in data.get("protocol_distribution", {}).items():
        stats.protocol_distribution[Protocol(name)] = count
    for name, count in data.get("protocol_bytes", {}).items():
        stats.protocol_bytes[Protocol(name)] = count

    for entry in data.get("endpoints", []):
        stats.endpoints[entry["ip_address"]] = EndpointStats(
            ip_address = entry["ip_address"],
            packets_sent = entry["packets_sent"],
            packets_received = entry["packets_received"],
            bytes_sent = entry["bytes_sent"],
            bytes_received = entry["bytes_received"],
        )
    for entry in data.get("conversations", []):
        key = (entry["endpoint_a"], entry["endpoint_b"])
        stats.conversations[key] = ConversationStats(**entry)
    for entry in data.get("bandwidth_samples", []):
        stats.bandwidth_samples.append(BandwidthSample(**entry))

    return stats


def _packet_from_dict(data: dict[str, Any]) -> PacketInfo:
    """
    Rebuild PacketInfo from the dictionary that packet_to_dict() returns
    """
    return PacketInfo(**{**data, "protocol": Protocol(data["protocol"])})


def load_from_json(filepath: Path) -> tuple[CaptureStatistics | None, list[PacketInfo]]:
    """
    Load capture data from JSON file
    """
    try:
        with filepath.open(encoding = "utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as e:
        raise ExportError(f"Cannot read {filepath}: {describe(e)}") from e

    try:
        statistics = data.get("statistics")
        stats = None if statistics is None else _statistics_from_dict(statistics)
        return stats, [_packet_from_dict(entry) for entry in data.get("packets", [])]
    except (AttributeError, KeyError, TypeError, ValueError) as e:
        raise ExportError(f"Cannot read {filepath}: not a netanal export") from e


__all__ = [
    "check_export_path",
    "export_endpoints_csv",
    "export_protocol_summary_csv",
    "export_to_csv",
    "export_to_json",
    "load_from_json",
    "packet_to_dict",
    "statistics_to_dict",
]
