"""
ⒸAngelaMos | 2026
output.py

Rich console output formatting for network traffic analysis

Handles all terminal display for capture sessions and analysis results.
The console instances are created once with environment-aware settings for
CI, NO_COLOR, and non-TTY environments. Display functions cover streaming
packet output, session summary panels, protocol tables, top talkers, and
bandwidth statistics. Warnings and errors go to stderr, so they never mix with
JSON output.

Text in square brackets is markup to Rich. The names of files and interfaces and
the filters of a user can contain such text, so they are escaped before printing.

Key exports:
  console - Shared Rich Console instance created by get_console()
  error_console - The same for stderr
  print_packet() - Streams a single packet line with protocol color coding
  print_protocol_table() - Renders protocol distribution as a Rich table
  print_top_talkers() - Renders the busiest endpoints ranked by bytes
  print_capture_summary() - Renders session totals in a bordered panel
  print_bandwidth_stats() - Renders min/max/avg bandwidth as a table
  print_status(), print_success(), print_warning(), print_error() - Print one line
  format_bytes() - Converts raw byte counts to human-readable strings
  format_duration() - Converts seconds to an hours/minutes/seconds string

Connects to:
  models.py - imports CaptureStatistics, PacketInfo, Protocol
  constants.py - imports ByteUnits, ProtocolColors, TimeConstants
  main.py - imports console and all print_* functions
"""

import os
import sys
from functools import partial

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from netanal.constants import ByteUnits, ProtocolColors, TimeConstants
from netanal.models import CaptureStatistics, PacketInfo, Protocol


def get_console(stderr: bool = False) -> Console:
    """
    Create console with environment-aware settings
    """
    # Rich would turn the ":b:" inside an IPv6 address into an emoji
    create = partial(Console, stderr = stderr, emoji = False)
    stream = sys.stderr if stderr else sys.stdout

    if not stream.isatty():
        return create(force_terminal = False, no_color = True)
    if os.environ.get("CI"):
        return create(force_terminal = True, force_interactive = False)
    if os.environ.get("NO_COLOR"):
        return create(no_color = True)
    return create()


console = get_console()
error_console = get_console(stderr = True)


def _get_protocol_color(protocol: Protocol) -> str:
    """
    Get Rich console color for a protocol
    """
    return ProtocolColors.RICH.get(protocol.value, "white")


def print_packet(packet: PacketInfo) -> None:
    """
    Print single packet information
    """
    color = _get_protocol_color(packet.protocol)
    port_info = ""

    if packet.src_port and packet.dst_port:
        port_info = f":{packet.src_port} -> :{packet.dst_port}"

    console.print(
        f"[{color}]{packet.protocol.value:5}[/{color}] "
        f"{packet.src_ip:15} -> {packet.dst_ip:15} "
        f"{port_info:20} "
        f"[dim]{packet.size:6} bytes[/dim]"
    )


def print_protocol_table(stats: CaptureStatistics) -> None:
    """
    Print protocol distribution table
    """
    table = Table(title = "Protocol Distribution")
    table.add_column("Protocol", style = "cyan", justify = "left")
    table.add_column("Packets", style = "green", justify = "right")
    table.add_column("Bytes", style = "yellow", justify = "right")
    table.add_column("Percentage", style = "magenta", justify = "right")

    percentages = stats.get_protocol_percentages()

    for protocol in sorted(stats.protocol_distribution.keys(), key = lambda p: p.value):
        count = stats.protocol_distribution[protocol]
        bytes_count = stats.protocol_bytes.get(protocol, 0)
        pct = percentages.get(protocol, 0.0)
        table.add_row(
            protocol.value,
            f"{count:,}",
            format_bytes(bytes_count),
            f"{pct:.1f}%",
        )

    console.print(table)


def print_top_talkers(stats: CaptureStatistics, limit: int = 10) -> None:
    """
    Print top talkers table
    """
    table = Table(title = f"Top {limit} Talkers")
    # On one line the headers would leave too little of 80 columns for an address
    add_column = partial(table.add_column, overflow = "fold")
    add_column("IP Address", style = "cyan", justify = "left")
    add_column("Packets\nSent", style = "green", justify = "right")
    add_column("Packets\nRecv", style = "yellow", justify = "right")
    add_column("Bytes\nSent", style = "blue", justify = "right")
    add_column("Bytes\nRecv", style = "magenta", justify = "right")
    add_column("Total", style = "white", justify = "right")

    top_talkers = stats.get_top_talkers(limit)

    for endpoint in top_talkers:
        table.add_row(
            endpoint.ip_address,
            f"{endpoint.packets_sent:,}",
            f"{endpoint.packets_received:,}",
            format_bytes(endpoint.bytes_sent),
            format_bytes(endpoint.bytes_received),
            format_bytes(endpoint.total_bytes),
        )

    console.print(table)


def print_capture_summary(stats: CaptureStatistics) -> None:
    """
    Print capture session summary panel
    """
    duration = stats.duration_seconds
    avg_bandwidth = stats.average_bandwidth

    summary_lines = [
        f"Duration: {format_duration(duration)}",
        f"Total Packets: {stats.total_packets:,}",
        f"Total Bytes: {format_bytes(stats.total_bytes)}",
        f"Average Bandwidth: {format_bytes(avg_bandwidth)}/s",
        f"Unique Endpoints: {len(stats.endpoints)}",
        f"Protocols Seen: {len(stats.protocol_distribution)}",
    ]
    if stats.dropped_packets is not None:
        summary_lines.insert(2, f"Dropped Packets: {stats.dropped_packets:,}")

    panel = Panel(
        "\n".join(summary_lines),
        title = "[bold]Capture Summary[/bold]",
        border_style = "green",
    )
    console.print(panel)


def print_bandwidth_stats(stats: CaptureStatistics) -> None:
    """
    Print bandwidth statistics
    """
    samples = stats.get_comparable_samples()
    if not samples:
        console.print("[yellow]No bandwidth samples recorded[/yellow]")
        return

    max_bps = max(s.bytes_per_second for s in samples)
    min_bps = min(s.bytes_per_second for s in samples)

    table = Table(title = "Bandwidth Statistics")
    table.add_column("Metric", style = "cyan")
    table.add_column("Value", style = "green", justify = "right")

    table.add_row("Peak", f"{format_bytes(max_bps)}/s")
    table.add_row("Minimum", f"{format_bytes(min_bps)}/s")
    table.add_row("Average", f"{format_bytes(stats.average_bandwidth)}/s")
    table.add_row("Samples", f"{len(samples)}")

    console.print(table)


def print_interfaces(interfaces: list[str]) -> None:
    """
    Print available network interfaces
    """
    table = Table(title = "Available Interfaces")
    table.add_column("Interface", style = "cyan")

    for iface in interfaces:
        table.add_row(escape(iface))

    console.print(table)


def print_status(message: str) -> None:
    """
    Print what a command is doing
    """
    console.print(f"[cyan]{escape(message)}[/cyan]", soft_wrap = True)


def print_error(message: str) -> None:
    """
    Print error message to stderr
    """
    error_console.print(f"[red]Error:[/red] {escape(message)}", soft_wrap = True)


def print_warning(message: str) -> None:
    """
    Print warning message to stderr
    """
    error_console.print(
        f"[yellow]Warning:[/yellow] {escape(message)}",
        soft_wrap = True
    )


def print_success(message: str) -> None:
    """
    Print success message
    """
    console.print(f"[green]Success:[/green] {escape(message)}", soft_wrap = True)


def format_bytes(num_bytes: int | float) -> str:
    """
    Format byte count with appropriate unit
    """
    for unit in ByteUnits.UNITS[:-1]:
        if abs(num_bytes) < ByteUnits.BYTES_PER_KB:
            return f"{num_bytes:.1f} {unit}"
        num_bytes /= ByteUnits.BYTES_PER_KB
    return f"{num_bytes:.1f} {ByteUnits.UNITS[-1]}"


def format_duration(seconds: float) -> str:
    """
    Format duration in human-readable form
    """
    if seconds < TimeConstants.SECONDS_PER_MINUTE:
        return f"{seconds:.1f}s"
    if seconds < TimeConstants.SECONDS_PER_HOUR:
        minutes = int(seconds // TimeConstants.SECONDS_PER_MINUTE)
        secs = seconds % TimeConstants.SECONDS_PER_MINUTE
        return f"{minutes}m {secs:.1f}s"
    hours = int(seconds // TimeConstants.SECONDS_PER_HOUR)
    minutes = int(
        (seconds % TimeConstants.SECONDS_PER_HOUR) // TimeConstants.SECONDS_PER_MINUTE
    )
    return f"{hours}h {minutes}m"


__all__ = [
    "console",
    "error_console",
    "format_bytes",
    "format_duration",
    "get_console",
    "print_bandwidth_stats",
    "print_capture_summary",
    "print_error",
    "print_interfaces",
    "print_packet",
    "print_protocol_table",
    "print_status",
    "print_success",
    "print_top_talkers",
    "print_warning",
]
