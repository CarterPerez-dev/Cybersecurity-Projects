"""
ⒸAngelaMos | 2026
output.py

Rich terminal output formatting for DNS results

Handles all visual presentation for query, reverse, trace, and batch
results, and the heading of WHOIS results. Uses Rich tables, panels, and tree
structures with color coding per record type. Also provides JSON serialization
used when the --json flag is passed from the CLI.

Names and values come from servers that anyone can run, so both consoles treat
every string as text. Markup and emoji codes are off, because Rich would hide
"[text]" in a record, crash on "[/]", and turn ":b:" in an IPv6 address into an
emoji. Highlighting is off, because Rich can take minutes for one long word. That
goes for JSON too, so print_json() colors it with a pattern of its own. Control
characters are written out as escape codes, because a terminal obeys them. A value
that needs a style has to go through plain(), because Rich leaves a ready-made
Text object alone. So does one in a panel title, where Rich always reads markup.

Key exports:
  console - Shared console for results on stdout
  error_console - Shared console on stderr for warnings, errors, and progress
  fixed_label - Builds styled text from markup written in this code base
  plain - Builds styled text from a name or value that was looked up
  print_results_table - Renders DNS records as a color-coded rounded table
  print_reverse_result - Renders PTR lookup output with hostname table
  print_trace_result - Renders the DNS resolution path as a Rich tree
  print_batch_results - Renders a summary table for multiple domain results
  results_to_json - Serializes one or more DNSResult objects to a JSON string
  trace_to_json - Serializes a TraceResult to a JSON string

Connects to:
  resolver.py - imports DNSResult, TraceResult, RecordType
  cli.py - all print_* functions and JSON serializers called in command handlers
  whois_lookup.py - prints WHOIS results on the shared console
"""

from __future__ import annotations

import json
import re
import sys
import unicodedata
from itertools import groupby
from typing import Any

from rich import box
from rich.console import Console, RenderableType
from rich.panel import Panel
from rich.status import Status
from rich.table import Table
from rich.text import Text
from rich.tree import Tree

from dnslookup.resolver import (
    DNSResult,
    RecordType,
    TraceResult,
)


CONTROL_CATEGORY = "C"
LAYOUT_CHARACTERS = "\t\n"
MIN_DOMAIN_WIDTH = 11
NO_HOST = "."
JSON_STYLE_PREFIX = "json."
JSON_TOKEN = re.compile(
    r'(?P<str>"(?:[^"\\]|\\.)*+")|(?P<number>-?\d[\d.eE+-]*)|(?P<brace>[][{}])'
)

RECORD_COLORS: dict[RecordType,
                    str] = {
                        RecordType.A: "green",
                        RecordType.AAAA: "blue",
                        RecordType.MX: "magenta",
                        RecordType.NS: "cyan",
                        RecordType.TXT: "yellow",
                        RecordType.CNAME: "red",
                        RecordType.SOA: "white",
                        RecordType.PTR: "bright_cyan",
                    }


def escape_controls(text: str) -> str:
    """
    Write control characters as escape codes, except for tabs and line breaks
    """
    shown = ""
    for char in text.replace("\r\n", "\n"):
        is_control = unicodedata.category(char).startswith(CONTROL_CATEGORY)
        if is_control and char not in LAYOUT_CHARACTERS:
            char = char.encode("unicode_escape").decode()
        shown += char

    return shown


class PlainConsole(Console):
    """
    Console that prints every string as text, whatever it contains
    """
    def __init__(self, stderr: bool = False) -> None:
        super().__init__(
            markup = False,
            emoji = False,
            highlight = False,
            stderr = stderr
        )

    def render_str(self, text: str, **options: Any) -> Text:
        """
        Convert a string to text, which Rich does for most strings it is given
        """
        return super().render_str(escape_controls(text), **options)

    def status(self, status: RenderableType, **options: Any) -> Status:
        """
        Show a spinner beside a message, which Rich would search for markup if it were a string
        """
        message = plain(status) if isinstance(status, str) else status
        return super().status(message, **options)


console = PlainConsole()
error_console = PlainConsole(stderr = True)


def get_record_color(record_type: RecordType) -> str:
    """
    Get the color for a record type
    """
    return RECORD_COLORS.get(record_type, "white")


def format_ttl(ttl: int) -> str:
    """
    Format TTL in human-readable format
    """
    if ttl >= 86400:
        days = ttl // 86400
        return f"{days}d"
    elif ttl >= 3600:
        hours = ttl // 3600
        return f"{hours}h"
    elif ttl >= 60:
        minutes = ttl // 60
        return f"{minutes}m"
    return f"{ttl}s"


def format_time(milliseconds: float) -> str:
    """
    Format a duration in milliseconds, or in seconds if it is a second or longer
    """
    if round(milliseconds) < 1000:
        return f"{milliseconds:.0f}ms"
    return f"{milliseconds / 1000:.1f}s"


def fixed_label(markup: str) -> Text:
    """
    Build styled text from markup, which must not contain a name or value that was looked up
    """
    return Text.from_markup(markup)


def plain(value: str, style: str = "") -> Text:
    """
    Build styled text from a name or value that was looked up
    """
    return Text(escape_controls(value), style = style)


def print_warning(message: str) -> None:
    """
    Print a warning to stderr
    """
    error_console.print(fixed_label("[yellow]Warning:[/yellow]"), message)


def print_json(payload: str) -> None:
    """
    Write JSON to stdout without wrapping it, in color only on a terminal
    """
    if sys.stdout.isatty():
        text = plain(payload)
        text.highlight_regex(JSON_TOKEN, style_prefix = JSON_STYLE_PREFIX)
        console.print(text, soft_wrap = True)
    else:
        print(payload)


def print_header(
    subject: str,
    title: str = "DNS Lookup",
    icon: str = ":globe_showing_americas:",
) -> None:
    """
    Print a styled header that names what was looked up
    """
    console.print()
    console.print(
        fixed_label(f"{icon} [bold cyan]{title}:[/bold cyan]"),
        plain(subject,
              "bold white"),
    )
    console.rule(style = "blue")


def print_results_table(result: DNSResult) -> None:
    """
    Display DNS results in a nice table
    """
    if not result.records:
        if not result.errors:
            console.print(
                Panel(
                    plain(f"No records found for {result.domain}",
                          "yellow"),
                    title = fixed_label("[yellow]Warning[/yellow]"),
                    border_style = "yellow",
                    expand = False,
                )
            )
        return

    table = Table(
        title = "DNS Records",
        title_style = "bold italic",
        box = box.ROUNDED,
        border_style = "blue",
        row_styles = ["",
                      "dim"],
        show_header = True,
        header_style = "bold cyan",
    )

    table.add_column("Type", width = 8, no_wrap = True)
    table.add_column("Value", style = "green", min_width = 30, overflow = "fold")
    table.add_column("TTL", justify = "right", style = "dim", width = 8)

    for record in result.records:
        color = get_record_color(record.record_type)
        value = plain(record.value)

        if record.priority is not None:
            value.append(f" (priority: {record.priority})", style = "dim")

        table.add_row(
            Text(record.record_type,
                 style = color),
            value,
            format_ttl(record.ttl),
        )

    console.print(table)


def print_summary(result: DNSResult) -> None:
    """
    Print summary line after results
    """
    record_count = len(result.records)
    time_str = format_time(result.query_time_ms)

    if record_count > 0:
        console.print(
            fixed_label(
                f"\n[green]:heavy_check_mark:[/green] Found [bold]{record_count}[/bold] record(s) in [cyan]{time_str}[/cyan]"
            )
        )
    elif not result.errors:
        console.print(
            fixed_label(f"\n[yellow]:warning:[/yellow] No records found ({time_str})")
        )

    if result.nameserver:
        console.print(plain(f"Nameserver: {result.nameserver}", "dim"))

    console.print()


def print_errors(result: DNSResult) -> None:
    """
    Print any errors that occurred
    """
    for error in result.errors:
        console.print(fixed_label("[red]:x:[/red]"), error)


def print_reverse_result(result: DNSResult) -> None:
    """
    Display reverse DNS lookup results
    """
    print_header(result.domain, "Reverse Lookup", ":mag:")

    if result.records:
        table = Table(
            title = "PTR Records",
            title_style = "bold italic",
            box = box.ROUNDED,
            border_style = "blue",
        )
        table.add_column("IP Address", style = "cyan", overflow = "fold")
        table.add_column("Hostname", style = "green", overflow = "fold")
        table.add_column("TTL", justify = "right", style = "dim", width = 8)

        for record in result.records:
            table.add_row(
                result.domain,
                record.value,
                format_ttl(record.ttl),
            )

        console.print(table)
        print_summary(result)
    else:
        print_errors(result)
        console.print()


def get_zone_label(zone: str, has_answered: bool) -> str:
    """
    Get the label that places a zone in the DNS hierarchy
    """
    if zone == ".":
        return "[.] Root"
    if "." not in zone:
        return f"[{zone}.] TLD"

    level = "Authoritative" if has_answered else "Zone"
    return f"[{zone}.] {level}"


def print_trace_result(result: TraceResult) -> None:
    """
    Display DNS trace as a tree visualization
    """
    print_header(result.domain, "DNS Trace", ":mag_right:")

    if result.hops:
        tree = Tree(
            fixed_label(
                "[bold blue]:globe_showing_americas: DNS Resolution Path[/bold blue]"
            ),
            guide_style = "blue",
        )

        for zone, group in groupby(result.hops, key = lambda hop: hop.zone):
            hops = list(group)
            label = get_zone_label(zone, hops[-1].is_authoritative)
            zone_node = tree.add(plain(label, "bold yellow"))

            for hop in hops:
                server_style = "green" if hop.is_authoritative else "cyan"
                server_line = fixed_label(f"[{server_style}]:arrow_right:[/] ")
                server_line.append_text(plain(hop.server, server_style))
                server_line.append_text(
                    plain(f" ({hop.server_ip or 'no address'})",
                          "dim")
                )
                zone_node.add(server_line).add(plain(hop.response, "dim"))

        console.print(tree)
        console.print()

    if result.error:
        console.print(fixed_label("[red]:x:[/red]"), result.error)
    elif result.final_answer and result.hops[-1].is_authoritative:
        console.print(
            fixed_label("[green]:heavy_check_mark:[/green] Resolution complete:"),
            plain(result.final_answer,
                  "bold green"),
        )
    elif result.final_answer:
        console.print(
            fixed_label("[yellow]Warning:[/yellow] Cached or intercepted answer:"),
            plain(result.final_answer,
                  "bold yellow"),
        )

    console.print(Text(f"Total hops: {len(result.hops)}", style = "dim"))
    console.print()


def print_batch_progress_header(total: int) -> None:
    """
    Print header for batch operations
    """
    print_header(f"{total} domains", "Batch Lookup", ":package:")


def get_batch_cell(result: DNSResult, record_type: RecordType) -> Text:
    """
    Get the first address for A records and the number of records for other types
    """
    if record_type in result.failed_types:
        return Text("err", style = "red")

    values = [
        r.value
        for r in result.records
        if r.record_type == record_type and r.value != NO_HOST
    ]
    if not values:
        return Text("-", style = "dim")

    return plain(values[0] if record_type == RecordType.A else str(len(values)))


def print_batch_results(
    results: list[DNSResult],
    record_types: list[RecordType],
    elapsed_ms: float
) -> None:
    """
    Display batch lookup results in a summary table with one column per record type
    """
    table = Table(
        title = "Batch Results",
        title_style = "bold italic",
        box = box.ROUNDED,
        border_style = "blue",
        row_styles = ["",
                      "dim"],
    )

    table.add_column(
        "Domain",
        style = "cyan",
        min_width = MIN_DOMAIN_WIDTH,
        overflow = "fold"
    )
    for record_type in record_types:
        table.add_column(
            record_type.value,
            justify = "center",
            min_width = len(record_type.value),
            no_wrap = record_type == RecordType.A,
        )
    table.add_column("Time", justify = "right", style = "dim", no_wrap = True)

    for result in results:
        cells = [get_batch_cell(result, record_type) for record_type in record_types]
        table.add_row(result.domain, *cells, format_time(result.query_time_ms))

    console.print(table)

    for result in results:
        for error in result.errors:
            console.print(fixed_label("[red]Error:[/red]"), f"{result.domain}: {error}")

    total_records = sum(len(r.records) for r in results)
    console.print(
        fixed_label(
            f"\n[green]:heavy_check_mark:[/green] {len(results)} domains, {total_records} total records in {format_time(elapsed_ms)}"
        )
    )
    console.print()


def result_to_dict(result: DNSResult) -> dict[str, Any]:
    """
    Convert one lookup result to the object that represents it in JSON
    """
    records = [
        {
            "type": r.record_type.value,
            "value": r.value,
            "ttl": r.ttl,
            "priority": r.priority,
        } for r in result.records
    ]

    return {
        "domain": result.domain,
        "records": records,
        "errors": result.errors,
        "query_time_ms": round(result.query_time_ms,
                               2),
        "nameserver": result.nameserver,
    }


def results_to_json(results: list[DNSResult] | DNSResult) -> str:
    """
    Convert one result to a JSON object, or a list of any length to a JSON array
    """
    if isinstance(results, DNSResult):
        return json.dumps(result_to_dict(results), indent = 2)

    return json.dumps([result_to_dict(result) for result in results], indent = 2)


def trace_to_json(result: TraceResult) -> str:
    """
    Convert trace result to JSON string
    """
    data = {
        "domain":
        result.domain,
        "hops": [
            {
                "zone": hop.zone,
                "server": hop.server,
                "server_ip": hop.server_ip,
                "response": hop.response,
                "is_authoritative": hop.is_authoritative,
            } for hop in result.hops
        ],
        "final_answer":
        result.final_answer,
        "error":
        result.error,
    }

    return json.dumps(data, indent = 2)
