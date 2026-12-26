"""
ⒸAngelaMos | 2026
test_visualization.py

Tests for what a chart claims about the traffic

Tests:
  TestBandwidthChart - the line ends where the last comparable sample is

Connects to:
  visualization.py - imports create_bandwidth_chart under test
  models.py - imports BandwidthSample and CaptureStatistics
"""

import matplotlib.pyplot as plt

from netanal.models import BandwidthSample, CaptureStatistics
from netanal.visualization import create_bandwidth_chart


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
