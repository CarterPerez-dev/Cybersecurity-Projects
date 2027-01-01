"""
ⒸAngelaMos | 2026
statistics.py

Thread-safe statistics collection for packet capture analysis

StatisticsCollector is called from a background consumer thread while
the capture engine enqueues packets. All internal state is protected by
a single threading.Lock. The timestamps of the packets divide a session into
bandwidth intervals, for a live capture as well as for a pcap file. A silence
adds at most two samples of zero, one at each end, however long it lasts, or
three if the session begins with it.

Key exports:
  StatisticsCollector - Thread-safe accumulator that builds CaptureStatistics from PacketInfo

Connects to:
  models.py - imports BandwidthSample, CaptureStatistics, ConversationStats, EndpointStats, PacketInfo, Protocol
  constants.py - imports CaptureDefaults for the default bandwidth sample interval
  capture.py - creates StatisticsCollector and calls record_packet() from the consumer thread
  main.py - creates StatisticsCollector to replay packets from a pcap file
"""

import threading
import time
from collections import defaultdict
from dataclasses import replace

from netanal.constants import CaptureDefaults
from netanal.models import (
    BandwidthSample,
    CaptureStatistics,
    ConversationStats,
    EndpointStats,
    PacketInfo,
    Protocol,
)


class StatisticsCollector:
    """
    Thread safe collector for packet capture statistics
    """
    def __init__(
        self,
        bandwidth_interval: float = CaptureDefaults.BANDWIDTH_SAMPLE_INTERVAL_SECONDS,
    ) -> None:
        """
        Initialize statistics collector with bandwidth sampling interval
        """
        self._lock = threading.Lock()
        self._bandwidth_interval = bandwidth_interval

        self._start_time: float = 0.0
        self._end_time: float | None = None
        self._interval_end: float = 0.0
        self._interval_bytes: int = 0
        self._interval_packets: int = 0

        self._total_packets: int = 0
        self._total_bytes: int = 0
        self._protocol_counts: dict[Protocol, int] = defaultdict(int)
        self._protocol_bytes: dict[Protocol, int] = defaultdict(int)
        self._endpoints: dict[str, EndpointStats] = {}
        self._conversations: dict[tuple[str, str], ConversationStats] = {}
        self._bandwidth_samples: list[BandwidthSample] = []

    def start(self, timestamp: float | None = None) -> None:
        """
        Mark the start of a session, now or at the time of the first packet in a file
        """
        with self._lock:
            self._start_time = time.time() if timestamp is None else timestamp
            self._end_time = None
            self._interval_end = self._start_time + self._bandwidth_interval

    def finish(self, timestamp: float | None = None) -> None:
        """
        Mark the end of a session and sample the interval that it cuts short
        """
        with self._lock:
            self._end_time = time.time() if timestamp is None else timestamp
            self._check_bandwidth_sample(self._end_time)
            if self._interval_packets:
                self._close_interval()

    def record_packet(self, packet: PacketInfo) -> None:
        """
        Record statistics for a captured packet (thread-safe)
        """
        with self._lock:
            self._check_bandwidth_sample(packet.timestamp)

            self._total_packets += 1
            self._total_bytes += packet.size
            self._interval_packets += 1
            self._interval_bytes += packet.size

            self._protocol_counts[packet.protocol] += 1
            self._protocol_bytes[packet.protocol] += packet.size

            self._update_endpoint(packet.src_ip, sent_bytes = packet.size)
            self._update_endpoint(packet.dst_ip, received_bytes = packet.size)

            self._update_conversation(packet.src_ip, packet.dst_ip, packet.size)

    def _update_endpoint(
        self,
        ip_address: str,
        sent_bytes: int = 0,
        received_bytes: int = 0,
    ) -> None:
        """
        Update statistics for a network endpoint
        """
        if ip_address not in self._endpoints:
            self._endpoints[ip_address] = EndpointStats(ip_address = ip_address)

        endpoint = self._endpoints[ip_address]
        if sent_bytes > 0:
            endpoint.packets_sent += 1
            endpoint.bytes_sent += sent_bytes
        if received_bytes > 0:
            endpoint.packets_received += 1
            endpoint.bytes_received += received_bytes

    def _update_conversation(
        self,
        src_ip: str,
        dst_ip: str,
        size: int,
    ) -> None:
        """
        Update statistics for a conversation between two endpoints
        """
        key = tuple(sorted([src_ip, dst_ip]))
        conv_key = (key[0], key[1])

        if conv_key not in self._conversations:
            self._conversations[conv_key] = ConversationStats(
                endpoint_a = conv_key[0],
                endpoint_b = conv_key[1],
            )

        conv = self._conversations[conv_key]
        conv.packets += 1
        conv.bytes_total += size

    def _check_bandwidth_sample(self, timestamp: float) -> None:
        """
        Sample the interval if it is over, and the first and last silent one after it
        """
        if timestamp >= self._interval_end:
            self._close_interval()
        if timestamp >= self._interval_end:
            self._close_interval()
        if timestamp >= self._interval_end:
            silence = timestamp - self._interval_end
            self._interval_end += silence - silence % self._bandwidth_interval
            self._close_interval()

    def _close_interval(self) -> None:
        """
        Record a bandwidth sample for the current interval and begin the next one
        """
        self._bandwidth_samples.append(
            BandwidthSample(
                timestamp = self._interval_end,
                bytes_per_second = self._interval_bytes / self._bandwidth_interval,
                packets_per_second = self._interval_packets / self._bandwidth_interval,
            )
        )
        self._interval_bytes = 0
        self._interval_packets = 0
        self._interval_end += self._bandwidth_interval

    def get_statistics(self) -> CaptureStatistics:
        """
        Get a snapshot of the statistics that no later packet changes (thread-safe)
        """
        with self._lock:
            return CaptureStatistics(
                start_time = self._start_time,
                end_time = time.time() if self._end_time is None else self._end_time,
                total_packets = self._total_packets,
                total_bytes = self._total_bytes,
                protocol_distribution = dict(self._protocol_counts),
                protocol_bytes = dict(self._protocol_bytes),
                endpoints = {
                    address: replace(endpoint)
                    for address, endpoint in self._endpoints.items()
                },
                conversations = {
                    pair: replace(conversation)
                    for pair, conversation in self._conversations.items()
                },
                bandwidth_samples = list(self._bandwidth_samples),
            )

    def reset(self) -> None:
        """
        Reset all statistics to initial state
        """
        with self._lock:
            self._start_time = 0.0
            self._end_time = None
            self._interval_end = 0.0
            self._interval_bytes = 0
            self._interval_packets = 0
            self._total_packets = 0
            self._total_bytes = 0
            self._protocol_counts = defaultdict(int)
            self._protocol_bytes = defaultdict(int)
            self._endpoints = {}
            self._conversations = {}
            self._bandwidth_samples = []

    @property
    def packet_count(self) -> int:
        """
        Get current packet count (thread-safe)
        """
        with self._lock:
            return self._total_packets

    @property
    def byte_count(self) -> int:
        """
        Get current byte count (thread-safe)
        """
        with self._lock:
            return self._total_bytes


__all__ = [
    "StatisticsCollector",
]
