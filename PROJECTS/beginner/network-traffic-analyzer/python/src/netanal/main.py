"""
ⒸAngelaMos | 2026
main.py

Typer CLI commands for network traffic analyzer

Defines the netanal CLI with six commands: capture, analyze, stats, export,
chart, and interfaces. Capture performs live sniffing via CaptureEngine with
optional verbose packet streaming and JSON output. The analyze, stats, export,
and chart commands load from a pcap file through _analyze_pcap_to_stats,
which replays packets through StatisticsCollector.

The modules below raise a NetAnalError for everything that can go wrong in daily
use. _report_errors() is the one place that turns it into a line on stderr and
exit code 1. An option with an impossible value, or one that does not go with the
others, is a usage error of Typer instead and ends with exit code 2.

Key exports:
  app - The Typer application instance, used as the entry point in __main__.py

Connects to:
  analyzer.py - calls analyze_pcap_file() for all pcap-based commands
  capture.py - imports CaptureConfig, CaptureEngine, GracefulCapture, check_capture_permissions, get_available_interfaces
  constants.py - imports CaptureDefaults for the sample interval, OptionLimits for the smallest value of an option
  exceptions.py - imports AnalysisError, CapturePermissionError, NetAnalError, and ValidationError
  export.py - calls check_export_path(), export_to_json(), export_to_csv(), statistics_to_dict()
  filters.py - builds the filter of a capture with FilterBuilder
  models.py - imports CaptureStatistics, PacketInfo, Protocol
  output.py - imports console and all print_* functions
  statistics.py - creates StatisticsCollector to process replayed pcap packets
  visualization.py - calls chart creation functions for the chart command
  __init__.py - imports __version__ for the --version flag
"""

import json
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated, Literal

import typer

from netanal import __version__
from netanal.analyzer import analyze_pcap_file
from netanal.capture import (
    CaptureConfig,
    CaptureEngine,
    GracefulCapture,
    check_capture_permissions,
    get_available_interfaces,
)
from netanal.constants import CaptureDefaults, OptionLimits
from netanal.exceptions import (
    AnalysisError,
    CapturePermissionError,
    NetAnalError,
    ValidationError,
)
from netanal.export import (
    check_export_path,
    check_output_file,
    export_to_csv,
    export_to_json,
    statistics_to_dict,
)
from netanal.filters import FilterBuilder
from netanal.models import CaptureStatistics, PacketInfo, Protocol
from netanal.output import (
    console,
    print_bandwidth_stats,
    print_capture_summary,
    print_error,
    print_interfaces,
    print_packet,
    print_protocol_table,
    print_status,
    print_success,
    print_top_talkers,
    print_warning,
)
from netanal.statistics import StatisticsCollector
from netanal.visualization import (
    create_bandwidth_chart,
    create_protocol_bar_chart,
    create_top_talkers_chart,
    generate_all_charts,
    save_chart,
)


ExportFormat = Literal["json", "csv"]
ChartType = Literal["protocols", "top-talkers", "bandwidth", "all"]

app = typer.Typer(
    name = "netanal",
    help =
    "[bold cyan]Network Traffic Analyzer[/bold cyan] - Capture and analyze packets",
    rich_markup_mode = "rich",
    no_args_is_help = True,
)


@contextmanager
def _report_errors() -> Generator[None]:
    """
    End a command with one line instead of a traceback, also usable as a decorator
    """
    try:
        yield
    except NetAnalError as e:
        print_error(str(e))
        raise typer.Exit(1) from e


def _analyze_pcap_to_stats(pcap_file: Path) -> tuple[CaptureStatistics,
                                                     list[PacketInfo]]:
    """
    Analyze a PCAP file and return statistics with packet list
    """
    packets, is_complete = analyze_pcap_file(str(pcap_file))
    if not is_complete:
        print_warning(
            f"{pcap_file} is cut off or damaged after packet {len(packets)}. "
            "Whatever follows is missing from the results"
        )

    in_order = sorted(packets, key = lambda packet: packet.timestamp)
    collector = StatisticsCollector()
    collector.start(in_order[0].timestamp if in_order else 0.0)

    for packet in in_order:
        collector.record_packet(packet)

    collector.finish(in_order[-1].timestamp if in_order else 0.0)

    return collector.get_statistics(), packets


def _build_filter(
    protocol: Protocol | None,
    port: int | None,
    host: str | None,
    expression: str | None,
) -> str | None:
    """
    Join the filter options of a capture, and leave a lone expression as it was typed

    The expression comes first, because vlan in it moves everything behind it
    """
    if protocol is None and port is None and host is None:
        return expression

    builder = FilterBuilder().raw(expression or "")
    try:
        if protocol is not None:
            builder.protocol(protocol)
        if port is not None:
            builder.port(port)
        if host is not None:
            builder.host(host)
    except ValidationError as e:
        raise typer.BadParameter(str(e)) from e
    return builder.build()


def version_callback(value: bool) -> None:
    """
    Display version and exit
    """
    if value:
        console.print(
            f"[bold cyan]netanal[/bold cyan] version [green]{__version__}[/green]"
        )
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool | None,
        typer.Option(
            "--version",
            "-v",
            help = "Show version and exit",
            callback = version_callback,
            is_eager = True,
        ),
    ] = None,
) -> None:
    """
    [bold cyan]Network Traffic Analyzer[/bold cyan]

    Capture and analyze network packets with protocol distribution,
    top talkers identification, and bandwidth visualization.
    """


@app.command()
@_report_errors()
def capture(
    interface: Annotated[
        str | None,
        typer.Option(
            "--interface",
            "-i",
            help = "Network interface to capture on",
        ),
    ] = None,
    protocol: Annotated[
        Protocol | None,
        typer.Option(
            "--protocol",
            "-p",
            case_sensitive = False,
            help = "Capture this protocol only",
        ),
    ] = None,
    port: Annotated[
        int | None,
        typer.Option(
            "--port",
            help = "Capture packets from or to this port only",
        ),
    ] = None,
    host: Annotated[
        str | None,
        typer.Option(
            "--host",
            help = "Capture packets from or to this IP address only",
        ),
    ] = None,
    filter_expr: Annotated[
        str | None,
        typer.Option(
            "--filter",
            "-f",
            help = "BPF filter expression, for everything the options above cannot say",
        ),
    ] = None,
    count: Annotated[
        int | None,
        typer.Option(
            "--count",
            "-c",
            min = OptionLimits.MIN_PACKET_COUNT,
            help = "Number of packets to capture",
        ),
    ] = None,
    timeout: Annotated[
        float | None,
        typer.Option(
            "--timeout",
            "-t",
            min = OptionLimits.MIN_TIMEOUT_SECONDS,
            help = "Capture timeout in seconds",
        ),
    ] = None,
    output: Annotated[
        Path | None,
        typer.Option(
            "--output",
            "-o",
            help = "Output file for results (JSON)",
        ),
    ] = None,
    verbose: Annotated[
        bool,
        typer.Option(
            "--verbose",
            help = "Show individual packets",
        ),
    ] = False,
) -> None:
    """
    [bold green]Capture[/bold green] live network packets

    Examples:
        netanal capture -i eth0 --count 100
        netanal capture --protocol dns --host 192.168.1.1
        netanal capture --filter "tcp port 80 or tcp port 8080" --timeout 30
        netanal capture -i lo -c 50 --verbose
    """
    bpf_filter = _build_filter(protocol, port, host, filter_expr)

    can_capture, msg = check_capture_permissions()
    if not can_capture:
        raise CapturePermissionError(f"Cannot capture packets: {msg}")

    config = CaptureConfig(
        interface = interface,
        bpf_filter = bpf_filter,
        packet_count = count,
        timeout_seconds = timeout,
    )

    packets_captured: list[PacketInfo] = []

    def on_packet(packet: PacketInfo) -> None:
        """
        Print a packet with --verbose, and keep it for --output
        """
        if verbose:
            print_packet(packet)
        if output:
            packets_captured.append(packet)

    engine = CaptureEngine(
        config = config,
        on_packet = on_packet if verbose or output else None
    )
    if output:
        check_export_path(output)

    print_status(f"Starting capture on {engine.interface}...")
    console.print("[dim]Press Ctrl+C to stop[/dim]\n")

    with GracefulCapture(engine) as cap:
        stats = cap.wait()

        console.print()
        print_capture_summary(stats)
        print_protocol_table(stats)
        print_top_talkers(stats)
        if stats.duration_seconds >= CaptureDefaults.BANDWIDTH_SAMPLE_INTERVAL_SECONDS:
            print_bandwidth_stats(stats)

        if output:
            export_to_json(stats, output, packets_captured)
            print_success(f"Results saved to {output}")


@app.command()
@_report_errors()
def analyze(
    pcap_file: Annotated[
        Path,
        typer.Argument(help = "PCAP file to analyze"),
    ],
    top_talkers: Annotated[
        int,
        typer.Option(
            "--top-talkers",
            "-t",
            min = OptionLimits.MIN_TOP_TALKERS,
            help = "Show top N talkers",
        ),
    ] = 10,
    json_output: Annotated[
        bool,
        typer.Option(
            "--json",
            "-j",
            help = "Output results as JSON",
        ),
    ] = False,
) -> None:
    """
    [bold green]Analyze[/bold green] packets from a PCAP file

    Examples:
        netanal analyze traffic.pcap
        netanal analyze traffic.pcap --top-talkers 20
        netanal analyze traffic.pcap --json
    """
    if not json_output:
        print_status(f"Analyzing {pcap_file}...")

    stats, _ = _analyze_pcap_to_stats(pcap_file)

    if json_output:
        typer.echo(json.dumps(statistics_to_dict(stats), indent = 2))
    else:
        print_capture_summary(stats)
        print_protocol_table(stats)
        print_top_talkers(stats, limit = top_talkers)


@app.command()
@_report_errors()
def stats(
    pcap_file: Annotated[
        Path,
        typer.Argument(help = "PCAP file to analyze"),
    ],
    bandwidth: Annotated[
        bool,
        typer.Option(
            "--bandwidth",
            "-b",
            help = "Show bandwidth statistics",
        ),
    ] = False,
    protocols: Annotated[
        bool,
        typer.Option(
            "--protocols",
            "-p",
            help = "Show protocol distribution",
        ),
    ] = False,
    endpoints: Annotated[
        bool,
        typer.Option(
            "--endpoints",
            "-e",
            help = "Show endpoint statistics",
        ),
    ] = False,
) -> None:
    """
    [bold green]Display statistics[/bold green] from a PCAP file

    Examples:
        netanal stats traffic.pcap --bandwidth
        netanal stats traffic.pcap --protocols --endpoints
    """
    stats_result, _ = _analyze_pcap_to_stats(pcap_file)

    print_capture_summary(stats_result)

    if protocols or (not bandwidth and not endpoints):
        print_protocol_table(stats_result)

    if endpoints:
        print_top_talkers(stats_result, limit = 20)

    if bandwidth:
        print_bandwidth_stats(stats_result)


@app.command("export")
@_report_errors()
def export_cmd(
    pcap_file: Annotated[
        Path,
        typer.Argument(help = "PCAP file to export"),
    ],
    output: Annotated[
        Path,
        typer.Option(
            "--output",
            "-o",
            help = "Output file path",
        ),
    ],
    format_type: Annotated[
        ExportFormat,
        typer.Option(
            "--format",
            "-f",
            help = "Output format",
        ),
    ] = "json",
) -> None:
    """
    [bold green]Export[/bold green] capture data to CSV or JSON

    Examples:
        netanal export traffic.pcap -o results.json -f json
        netanal export traffic.pcap -o packets.csv -f csv
    """
    stats, packets = _analyze_pcap_to_stats(pcap_file)

    check_output_file(pcap_file, output)
    if format_type == "json":
        export_to_json(stats, output, packets)
    elif format_type == "csv":
        export_to_csv(packets, output)

    print_success(f"Exported to {output}")


@app.command()
@_report_errors()
def chart(
    pcap_file: Annotated[
        Path,
        typer.Argument(help = "PCAP file to visualize"),
    ],
    chart_type: Annotated[
        ChartType,
        typer.Option(
            "--type",
            "-t",
            help = "Chart type",
        ),
    ] = "all",
    output: Annotated[
        Path | None,
        typer.Option(
            "--output",
            "-o",
            help = "Output file path (for single chart)",
        ),
    ] = None,
    output_dir: Annotated[
        Path | None,
        typer.Option(
            "--output-dir",
            "-d",
            help = "Output directory (for all charts)",
        ),
    ] = None,
) -> None:
    """
    [bold green]Generate charts[/bold green] from capture data

    Examples:
        netanal chart traffic.pcap --type protocols -o protocols.png
        netanal chart traffic.pcap --type all -d ./charts/
    """
    if chart_type == "all" and output is not None:
        raise typer.BadParameter(
            "One file cannot hold all charts. Choose one with --type, or a "
            "directory with --output-dir",
            param_hint = "--output",
        )
    if chart_type != "all" and output_dir is not None:
        raise typer.BadParameter(
            "Only --type all writes to a directory. Name the file of a single "
            "chart with --output",
            param_hint = "--output-dir",
        )

    stats, packets = _analyze_pcap_to_stats(pcap_file)
    if not packets:
        raise AnalysisError(f"Cannot draw a chart: {pcap_file} holds no packets")

    if chart_type == "all":
        out_dir = output_dir or Path()
        generated = generate_all_charts(stats, out_dir, source = pcap_file)
        for path in generated:
            print_success(f"Generated {path}")
    else:
        if not output:
            output = Path(f"{chart_type}.png")

        if chart_type == "protocols":
            fig = create_protocol_bar_chart(stats)
        elif chart_type == "top-talkers":
            fig = create_top_talkers_chart(stats)
        else:
            fig = create_bandwidth_chart(stats)

        save_chart(fig, output, source = pcap_file)
        print_success(f"Generated {output}")


@app.command()
def interfaces() -> None:
    """
    [bold green]List[/bold green] available network interfaces
    """
    ifaces = get_available_interfaces()
    if not ifaces:
        print_warning("No interfaces found")
        raise typer.Exit(0)

    print_interfaces(ifaces)


if __name__ == "__main__":
    app()
