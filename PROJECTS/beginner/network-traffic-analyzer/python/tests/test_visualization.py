"""
ⒸAngelaMos | 2026
test_visualization.py

Tests for what a chart claims about the traffic

Tests:
  TestBandwidthChart - the line ends where the last comparable sample is
  TestProtocolColors - a protocol has the same color in the charts and in the console

Connects to:
  visualization.py - imports the chart functions under test
  output.py - prints a packet to compare its color
  models.py - imports BandwidthSample, CaptureStatistics, PacketInfo, and Protocol
"""

import io
import re

import matplotlib.pyplot as plt
import pytest

from matplotlib.colors import to_hex
from rich.console import Console

from netanal import output
from netanal.models import (
    BandwidthSample,
    CaptureStatistics,
    PacketInfo,
    Protocol,
)
from netanal.visualization import (
    create_bandwidth_chart,
    create_protocol_bar_chart,
    create_protocol_pie_chart,
)


class TestBandwidthChart:
    """
    Tests for create_bandwidth_chart
    """
    def test_steady_traffic_is_a_flat_line(self):
        """
        Verify the line does not drop because the capture ended inside a second
        """
        rates = [(1.0, 2048), (2.0, 2048), (3.0, 2048), (4.0, 10)]
        samples = [
            BandwidthSample(
                timestamp = second,
                bytes_per_second = rate,
                packets_per_second = 2,
            ) for second, rate in rates
        ]

        figure = create_bandwidth_chart(
            CaptureStatistics(end_time = 3.1,
                              bandwidth_samples = samples)
        )
        line = figure.axes[0].lines[0]
        plt.close(figure)

        assert list(line.get_xdata()) == [0.0, 1.0, 2.0]
        assert list(line.get_ydata()) == [2.0, 2.0, 2.0]


class TestProtocolColors:
    """
    Tests for the color by which a protocol is recognized
    """
    @pytest.mark.parametrize("protocol", Protocol)
    def test_same_in_the_console_and_in_both_charts(self, protocol, monkeypatch):
        """
        Verify a protocol has one color wherever it appears
        """
        statistics = CaptureStatistics(protocol_distribution = {protocol: 1})
        bars = create_protocol_bar_chart(statistics)
        pie = create_protocol_pie_chart(statistics)
        in_the_charts = {
            to_hex(chart.axes[0].patches[0].get_facecolor())
            for chart in (bars, pie)
        }
        plt.close("all")
        terminal = Console(
            file = io.StringIO(),
            force_terminal = True,
            color_system = "truecolor",
            no_color = False,
        )
        monkeypatch.setattr(output, "console", terminal)

        output.print_packet(PacketInfo(0.0, "10.0.0.1", "10.0.0.2", protocol, 60))

        name = re.search(
            rf"\x1b\[38;2;(\d+);(\d+);(\d+)m{protocol} *\x1b\[0m",
            terminal.file.getvalue(),
        )
        in_the_console = "#{:02x}{:02x}{:02x}".format(*map(int, name.groups()))
        assert in_the_charts == {in_the_console}
