"""
ⒸAngelaMos | 2026
export.py

Export capture data to CSV and JSON formats

Serializes CaptureStatistics and PacketInfo to disk. JSON export is
selective: ExportOptions has a flag for the packets, the endpoints, the
conversations, and one for the rest of the statistics. Separate CSV helpers
write endpoint stats and protocol summaries as standalone files.

load_from_json() reconstructs everything that a JSON export contains. It also
reads the output of analyze --json, which has the statistics at the top level. A
part is either left out or complete. An unknown name, a missing field, or a value
of the wrong type means that something else wrote the file, and it is refused as
a whole. So is a file without any part. Only dropped_packets may be missing,
because version 0.1 did not have it.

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
from dataclasses import replace
from pathlib import Path
from typing import Any, Literal, TextIO, get_type_hints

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


STORED_TOTALS = (
    "start_time",
    "end_time",
    "total_packets",
    "total_bytes",
    "dropped_packets",
)
COMPUTED_TOTALS = {"duration_seconds": float, "average_bandwidth": float}
COMPUTED_FOR_ENDPOINTS = {"total_bytes": int}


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


def check_output_file(source: Path, target: Path) -> None:
    """
    Refuse to replace the input capture, even through a link
    """
    try:
        if target.samefile(source):
            raise ExportError(f"Cannot overwrite input capture {source} with {target}")
    except FileNotFoundError:
        return
    except OSError as e:
        raise ExportError(f"Cannot check {target}: {describe(e)}") from e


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

    parts_with_an_option = {
        "endpoints": options.include_endpoints,
        "conversations": options.include_conversations,
    }
    statistics = {
        name: part
        for name, part in statistics_to_dict(stats).items()
        if parts_with_an_option.get(name, options.include_statistics)
    }

    data: dict[str, Any] = {}

    if statistics:
        data["statistics"] = statistics

    if options.include_packets and packets is not None:
        data["packets"] = [packet_to_dict(p) for p in packets]

    indent = 2 if options.pretty_print else None

    with _open_export(filepath) as f:
        json.dump(data, f, indent = indent)


def export_to_csv(packets: list[PacketInfo], filepath: Path) -> None:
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


def _convert(value: Any, expected: Any) -> Any:
    """
    Return a value from a JSON file as the type that a field needs, or refuse it
    """
    if expected is Protocol:
        return Protocol(value)
    accepted = int | float if expected is float else expected
    if isinstance(value, bool) or not isinstance(value, accepted):
        raise TypeError(f"{value!r} is no {expected}")
    return value


def _read_fields(
    entry: dict[str,
                Any],
    types: dict[str,
                Any],
    computed: dict[str,
                   Any],
) -> dict[str,
          Any]:
    """
    Return the values of an entry that has exactly the given fields, but no computed ones
    """
    if entry.keys() != types.keys() | computed.keys():
        raise ValueError(f"Expected {sorted(types | computed)}, got {sorted(entry)}")
    values = {
        name: _convert(entry[name],
                       expected)
        for name, expected in (types | computed).items()
    }
    return {name: values[name] for name in types}


def _rebuild[T](
    model: type[T],
    entries: list[dict[str,
                       Any]],
    computed: dict[str,
                   Any] | None = None,
) -> list[T]:
    """
    Rebuild the objects of a list, each from a dictionary with all of its fields
    """
    if not isinstance(entries, list):
        raise TypeError(f"{entries!r} is no list")
    types = get_type_hints(model)
    return [model(**_read_fields(entry, types, computed or {})) for entry in entries]


def _rebuild_counts(counts: dict[str, Any]) -> dict[Protocol, int]:
    """
    Rebuild the numbers that are stored per protocol
    """
    return {Protocol(name): _convert(count, int) for name, count in counts.items()}


def _statistics_from_dict(data: dict[str, Any]) -> CaptureStatistics:
    """
    Rebuild CaptureStatistics, with its defaults for a part that the export left out
    """
    if not data:
        raise ValueError("No statistics")

    endpoints = _rebuild(
        EndpointStats,
        data.get("endpoints",
                 []),
        COMPUTED_FOR_ENDPOINTS
    )
    conversations = _rebuild(ConversationStats, data.get("conversations", []))
    stats = CaptureStatistics(
        endpoints = {e.ip_address: e
                     for e in endpoints},
        conversations = {(c.endpoint_a,
                          c.endpoint_b): c
                         for c in conversations},
    )

    session = {
        name: part
        for name, part in data.items()
        if name not in ("endpoints", "conversations")
    }
    if not session:
        return stats

    stats.protocol_distribution = _rebuild_counts(session.pop("protocol_distribution"))
    stats.protocol_bytes = _rebuild_counts(session.pop("protocol_bytes"))
    stats.bandwidth_samples = _rebuild(
        BandwidthSample,
        session.pop("bandwidth_samples")
    )
    session.setdefault("dropped_packets", None)
    types = get_type_hints(CaptureStatistics)
    totals = _read_fields(
        session,
        {name: types[name]
         for name in STORED_TOTALS},
        COMPUTED_TOTALS,
    )
    return replace(stats, **totals)


def load_from_json(filepath: Path) -> tuple[CaptureStatistics | None, list[PacketInfo]]:
    """
    Load what export_to_json() or analyze --json has written, and refuse all else
    """
    try:
        with filepath.open(encoding = "utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError, RecursionError) as e:
        raise ExportError(f"Cannot read {filepath}: {describe(e)}") from e

    try:
        is_export = bool(data) and data.keys() <= {"statistics", "packets"}
        parts = data if is_export else {"statistics": data}
        stats = None
        if "statistics" in parts:
            stats = _statistics_from_dict(parts["statistics"])
        return stats, _rebuild(PacketInfo, parts.get("packets", []))
    except (AttributeError, KeyError, TypeError, ValueError) as e:
        raise ExportError(f"Cannot read {filepath}: not a netanal export") from e


__all__ = [
    "check_export_path",
    "check_output_file",
    "export_endpoints_csv",
    "export_protocol_summary_csv",
    "export_to_csv",
    "export_to_json",
    "load_from_json",
    "packet_to_dict",
    "statistics_to_dict",
]
