"""
ⒸAngelaMos | 2026
visualization.py

Matplotlib chart generation for network traffic analysis

Generates PNG charts from CaptureStatistics. The Agg backend is forced
at import time so charts work without a display. Protocol colors come
from ProtocolColors.HEX, a palette that only partly matches the colors of
the Rich console. All chart functions return a Figure so the caller controls
save timing.

Key exports:
  create_protocol_pie_chart() - Pie chart of packet count by protocol
  create_protocol_bar_chart() - Bar chart of packet count by protocol, sorted descending
  create_top_talkers_chart() - Horizontal bar chart of sent vs received bytes per IP
  create_bandwidth_chart() - Dual-axis line chart of KB/s and packets/s over time
  save_chart() - Saves a Figure to disk at the specified DPI and closes it
  generate_all_charts() - Generates all four charts and saves them to an output directory

Connects to:
  models.py - imports CaptureStatistics, Protocol
  constants.py - imports ByteUnits, ChartDefaults, ProtocolColors
  exceptions.py - raises ExportError for charts that cannot be written
  main.py - calls individual chart functions and generate_all_charts() from the chart command
"""

from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path

import matplotlib


matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.figure import Figure

from netanal.constants import ByteUnits, ChartDefaults, ProtocolColors
from netanal.exceptions import ExportError, describe
from netanal.models import CaptureStatistics, Protocol


def _get_protocol_hex_color(protocol: Protocol) -> str:
    """
    Get matplotlib hex color for a protocol
    """
    return ProtocolColors.HEX.get(protocol.value, ProtocolColors.HEX["OTHER"])


def create_protocol_pie_chart(
    stats: CaptureStatistics,
    title: str = "Protocol Distribution",
) -> Figure:
    """
    Create pie chart showing protocol distribution by packet count
    """
    fig, ax = plt.subplots(figsize = ChartDefaults.FIGSIZE_SQUARE)

    protocols = list(stats.protocol_distribution.keys())
    counts = [stats.protocol_distribution[p] for p in protocols]
    colors = [_get_protocol_hex_color(p) for p in protocols]
    labels = [p.value for p in protocols]

    autotexts = ax.pie(
        counts,
        labels = labels,
        colors = colors,
        autopct = "%1.1f%%",
        startangle = 90,
        pctdistance = 0.85,
    )[-1]

    for autotext in autotexts:
        autotext.set_fontsize(ChartDefaults.FONT_SIZE_SMALL)
        autotext.set_color("white")
        autotext.set_fontweight("bold")

    ax.set_title(title, fontsize = ChartDefaults.FONT_SIZE_LARGE, fontweight = "bold")
    plt.tight_layout()

    return fig


def create_protocol_bar_chart(
    stats: CaptureStatistics,
    title: str = "Protocol Distribution",
) -> Figure:
    """
    Create bar chart showing protocol distribution
    """
    fig, ax = plt.subplots(figsize = ChartDefaults.FIGSIZE_STANDARD)

    protocols = sorted(
        stats.protocol_distribution.keys(),
        key = lambda p: stats.protocol_distribution[p],
        reverse = True,
    )
    counts = [stats.protocol_distribution[p] for p in protocols]
    colors = [_get_protocol_hex_color(p) for p in protocols]
    labels = [p.value for p in protocols]

    bars = ax.bar(
        labels,
        counts,
        color = colors,
        edgecolor = "black",
        linewidth = ChartDefaults.LINE_WIDTH_THIN,
    )

    for bar, count in zip(bars, counts, strict = False):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height() + max(counts) * 0.01,
            f"{count:,}",
            ha = "center",
            va = "bottom",
            fontsize = ChartDefaults.FONT_SIZE_SMALL,
        )

    ax.set_xlabel("Protocol", fontsize = ChartDefaults.FONT_SIZE_MEDIUM)
    ax.set_ylabel("Packet Count", fontsize = ChartDefaults.FONT_SIZE_MEDIUM)
    ax.set_title(title, fontsize = ChartDefaults.FONT_SIZE_LARGE, fontweight = "bold")
    ax.grid(axis = "y", alpha = ChartDefaults.GRID_ALPHA)
    plt.tight_layout()

    return fig


def create_top_talkers_chart(
    stats: CaptureStatistics,
    limit: int = 10,
    title: str = "Top Talkers by Traffic Volume",
) -> Figure:
    """
    Create horizontal bar chart showing top talkers
    """
    fig, ax = plt.subplots(figsize = ChartDefaults.FIGSIZE_TALL)

    top_talkers = stats.get_top_talkers(limit)

    if not top_talkers:
        ax.text(0.5, 0.5, "No data available", ha = "center", va = "center")
        return fig

    ips = [e.ip_address for e in reversed(top_talkers)]
    sent_bytes = [e.bytes_sent / ByteUnits.BYTES_PER_KB for e in reversed(top_talkers)]
    recv_bytes = [
        e.bytes_received / ByteUnits.BYTES_PER_KB for e in reversed(top_talkers)
    ]

    y_pos = range(len(ips))

    ax.barh(
        y_pos,
        sent_bytes,
        height = ChartDefaults.BAR_HEIGHT,
        label = "Sent",
        color = ProtocolColors.HEX["TCP"],
        edgecolor = "black",
        linewidth = ChartDefaults.LINE_WIDTH_THIN,
    )
    ax.barh(
        [y + ChartDefaults.BAR_HEIGHT for y in y_pos],
        recv_bytes,
        height = ChartDefaults.BAR_HEIGHT,
        label = "Received",
        color = ProtocolColors.HEX["UDP"],
        edgecolor = "black",
        linewidth = ChartDefaults.LINE_WIDTH_THIN,
    )

    ax.set_yticks([y + ChartDefaults.BAR_HEIGHT / 2 for y in y_pos])
    ax.set_yticklabels(ips)
    ax.set_xlabel("Traffic (KB)", fontsize = ChartDefaults.FONT_SIZE_MEDIUM)
    ax.set_ylabel("IP Address", fontsize = ChartDefaults.FONT_SIZE_MEDIUM)
    ax.set_title(title, fontsize = ChartDefaults.FONT_SIZE_LARGE, fontweight = "bold")
    ax.legend(loc = "lower right")
    ax.grid(axis = "x", alpha = ChartDefaults.GRID_ALPHA)
    plt.tight_layout()

    return fig


def create_bandwidth_chart(
    stats: CaptureStatistics,
    title: str = "Bandwidth Over Time",
) -> Figure:
    """
    Create line chart showing bandwidth over time
    """
    fig, ax = plt.subplots(figsize = ChartDefaults.FIGSIZE_WIDE)

    samples = stats.get_comparable_samples()
    if not samples:
        ax.text(0.5, 0.5, "No bandwidth data available", ha = "center", va = "center")
        return fig

    base_time = samples[0].timestamp

    times = [(s.timestamp - base_time) for s in samples]
    bps = [s.bytes_per_second / ByteUnits.BYTES_PER_KB for s in samples]
    pps = [s.packets_per_second for s in samples]

    ax.plot(
        times,
        bps,
        color = ProtocolColors.HEX["TCP"],
        linewidth = ChartDefaults.LINE_WIDTH_NORMAL,
        label = "Bandwidth (KB/s)",
        marker = "o",
        markersize = ChartDefaults.MARKER_SIZE,
    )

    ax2 = ax.twinx()
    ax2.plot(
        times,
        pps,
        color = ProtocolColors.HEX["HTTP"],
        linewidth = ChartDefaults.LINE_WIDTH_NORMAL,
        label = "Packets/s",
        linestyle = "--",
        marker = "s",
        markersize = ChartDefaults.MARKER_SIZE,
    )

    ax.set_xlabel("Time (seconds)", fontsize = ChartDefaults.FONT_SIZE_MEDIUM)
    ax.set_ylabel(
        "Bandwidth (KB/s)",
        fontsize = ChartDefaults.FONT_SIZE_MEDIUM,
        color = ProtocolColors.HEX["TCP"]
    )
    ax2.set_ylabel(
        "Packets/s",
        fontsize = ChartDefaults.FONT_SIZE_MEDIUM,
        color = ProtocolColors.HEX["HTTP"]
    )
    ax.set_title(title, fontsize = ChartDefaults.FONT_SIZE_LARGE, fontweight = "bold")

    lines1, labels1 = ax.get_legend_handles_labels()
    lines2, labels2 = ax2.get_legend_handles_labels()
    ax.legend(lines1 + lines2, labels1 + labels2, loc = "upper right")

    ax.grid(alpha = ChartDefaults.GRID_ALPHA)
    plt.tight_layout()

    return fig


@contextmanager
def _writing(path: Path) -> Generator[None]:
    """
    Raise ExportError for a chart in an impossible place or an unknown format
    """
    try:
        yield
    except (OSError, ValueError) as e:
        raise ExportError(f"Cannot write {path}: {describe(e)}") from e


def save_chart(fig: Figure, filepath: Path, dpi: int = ChartDefaults.DPI) -> None:
    """
    Save matplotlib figure to file
    """
    try:
        with _writing(filepath):
            fig.savefig(filepath, dpi = dpi, bbox_inches = "tight", facecolor = "white")
    finally:
        plt.close(fig)


def generate_all_charts(
    stats: CaptureStatistics,
    output_dir: Path,
    prefix: str = "capture",
) -> list[Path]:
    """
    Generate all charts and save to output directory
    """
    with _writing(output_dir):
        output_dir.mkdir(parents = True, exist_ok = True)
    generated: list[Path] = []

    if stats.protocol_distribution:
        pie_path = output_dir / f"{prefix}_protocol_pie.png"
        fig = create_protocol_pie_chart(stats)
        save_chart(fig, pie_path)
        generated.append(pie_path)

        bar_path = output_dir / f"{prefix}_protocol_bar.png"
        fig = create_protocol_bar_chart(stats)
        save_chart(fig, bar_path)
        generated.append(bar_path)

    if stats.endpoints:
        talkers_path = output_dir / f"{prefix}_top_talkers.png"
        fig = create_top_talkers_chart(stats)
        save_chart(fig, talkers_path)
        generated.append(talkers_path)

    if stats.bandwidth_samples:
        bandwidth_path = output_dir / f"{prefix}_bandwidth.png"
        fig = create_bandwidth_chart(stats)
        save_chart(fig, bandwidth_path)
        generated.append(bandwidth_path)

    return generated


__all__ = [
    "create_bandwidth_chart",
    "create_protocol_bar_chart",
    "create_protocol_pie_chart",
    "create_top_talkers_chart",
    "generate_all_charts",
    "save_chart",
]
