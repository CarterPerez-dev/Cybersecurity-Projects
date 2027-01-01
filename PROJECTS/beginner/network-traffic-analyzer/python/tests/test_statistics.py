"""
ⒸAngelaMos | 2026
test_statistics.py

Tests for how packets are spread over time

Packets carry the timestamps of a capture that is long over, which is what a
pcap file contains. Duration, average, and bandwidth samples have to follow
those timestamps and not the clock of the machine that reads them.

Tests:
  TestSession - start, end, and average of a session, and results taken in the middle of it
  TestBandwidthSamples - one sample per second of traffic, and at most two for a silence after it

Connects to:
  statistics.py - imports StatisticsCollector under test
  models.py - imports PacketInfo and Protocol
"""

from copy import deepcopy

import pytest

from netanal.models import PacketInfo, Protocol
from netanal.statistics import StatisticsCollector


START = 1_700_000_000.0
YEAR = 365 * 24 * 3600.0


def packet(second, size = 1000):
    """
    Build a packet that arrived the given number of seconds after the start
    """
    return PacketInfo(
        timestamp = START + second,
        src_ip = "10.0.0.1",
        dst_ip = "10.0.0.2",
        protocol = Protocol.TCP,
        size = size,
    )


def record(seconds, size = 1000):
    """
    Record one packet at each of the given times and return the statistics
    """
    collector = StatisticsCollector()
    collector.start(START + seconds[0])
    for second in seconds:
        collector.record_packet(packet(second, size))
    collector.finish(START + seconds[-1])
    return collector.get_statistics()


def rates(statistics):
    """
    Get the time and the byte rate of every sample, relative to the start
    """
    return [
        (sample.timestamp - START,
         sample.bytes_per_second) for sample in statistics.bandwidth_samples
    ]


class TestSession:
    """
    Tests for the time a session covers
    """
    def test_follows_the_timestamps_of_the_packets(self):
        """
        Verify a minute of traffic is a minute, however fast it was read
        """
        statistics = record([i / 10 for i in range(600)])

        assert statistics.start_time == START
        assert statistics.duration_seconds == pytest.approx(59.9)
        assert statistics.average_bandwidth == pytest.approx(600_000 / 59.9)

    def test_ends_when_the_capture_ends(self):
        """
        Verify the end does not move while the results are being read
        """
        collector = StatisticsCollector()
        collector.start()
        collector.finish()

        first = collector.get_statistics()

        assert collector.get_statistics() == first
        assert first.end_time >= first.start_time > START

    def test_snapshot_does_not_go_on_counting(self):
        """
        Verify a later packet changes no number in a result that was handed out
        """
        collector = StatisticsCollector()
        collector.start(START)
        collector.record_packet(packet(0.0))

        snapshot = collector.get_statistics()
        before = deepcopy(snapshot)
        collector.record_packet(packet(1.5))

        assert snapshot == before
        assert snapshot.endpoints["10.0.0.1"].bytes_sent == snapshot.total_bytes
        assert collector.get_statistics().endpoints["10.0.0.1"].bytes_sent == 2_000


class TestBandwidthSamples:
    """
    Tests for bandwidth sampling
    """
    def test_steady_traffic_gives_one_equal_sample_per_second(self):
        """
        Verify every second of steady traffic has the same rate
        """
        statistics = record([i / 10 for i in range(600)])

        assert rates(statistics) == [(second, 10_000) for second in range(1, 61)]
        assert {s.packets_per_second for s in statistics.bandwidth_samples} == {10}

    def test_short_capture_has_a_sample_without_a_false_peak(self):
        """
        Verify packets microseconds apart do not count as gigabytes per second
        """
        assert rates(record([0.0, 0.000001])) == [(1, 2_000)]

    def test_burst_is_not_averaged_over_the_silence_after_it(self):
        """
        Verify a peak keeps its height and the silence shows as zero
        """
        statistics = record([0.0] * 100 + [50.5])

        assert rates(statistics) == [(1, 100_000), (2, 0), (50, 0), (51, 1_000)]

    def test_one_silent_second(self):
        """
        Verify a pause of a single second gives a single sample
        """
        assert rates(record([0.0, 2.0])) == [(1, 1_000), (2, 0), (3, 1_000)]

    def test_packets_years_apart_do_not_fill_the_memory(self):
        """
        Verify timestamps from a file cannot demand a sample per second for years
        """
        statistics = record([0.0, 10 * YEAR])

        assert len(statistics.bandwidth_samples) == 4
        assert statistics.duration_seconds == 10 * YEAR

    def test_silence_at_the_end_counts(self):
        """
        Verify a capture that goes quiet does not end on its last busy second
        """
        collector = StatisticsCollector()
        collector.start(START)
        collector.record_packet(packet(0.5))
        collector.finish(START + 10)

        assert rates(collector.get_statistics()) == [(1, 1_000), (2, 0), (10, 0)]

    def test_session_that_begins_with_silence(self):
        """
        Verify the first second counts as well, although nothing arrived in it
        """
        collector = StatisticsCollector()
        collector.start(START)
        collector.finish(START + 10)

        assert rates(collector.get_statistics()) == [(1, 0), (2, 0), (10, 0)]
