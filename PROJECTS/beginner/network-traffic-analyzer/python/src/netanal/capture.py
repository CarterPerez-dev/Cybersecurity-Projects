"""
ⒸAngelaMos | 2026
capture.py

Scapy-based packet capture engine with BPF filtering and producer-consumer pattern

Runs Scapy's AsyncSniffer as the producer and a daemon thread as the consumer.
Captured packets are queued and processed off the sniffer thread to avoid
dropping packets under load. When a capture ends, the packets still queued are
processed before the statistics are returned, and the packets that were lost on
the way, in the kernel or on a full queue, are counted. GracefulCapture wraps
CaptureEngine as a context manager that turns SIGINT and SIGTERM into requests to
stop, so Ctrl+C ends the capture and keeps its results. The next Ctrl+C ends the
work on the queue as well, and what is left in it counts as lost. Python handles
signals in the main thread only, so in any other thread the capture leaves them
alone. Linux hands a loopback capture every packet twice. l2socket() skips the
copy that leaves, and IGNORE_OUTGOING keeps it out of the drop count, which
start() reads once to reset it.

Whatever makes a capture impossible is raised as a CaptureError or
InvalidFilterError when the engine is created or started, not from a thread later.

Key exports:
  CaptureEngine - Producer-consumer capture engine with start(), request_stop(), stop(), and wait()
  GracefulCapture - Context manager that turns signals into requests to stop until it is left
  capture_packets() - Convenience function for one-shot captures with default settings
  resolve_interface() - Returns the name of the interface a capture will run on
  get_available_interfaces() - Returns available network interface names from Scapy
  check_capture_permissions() - Checks OS-level permissions for raw packet capture

Connects to:
  models.py - imports CaptureConfig, CaptureStatistics, PacketInfo
  analyzer.py - calls extract_packet_info() in the consumer thread
  constants.py - imports NPCAP_MISSING, CaptureDefaults, NpcapPaths, PacketSocket
  exceptions.py - raises CaptureError, CapturePermissionError, InvalidFilterError, NpcapNotFoundError
  filters.py - calls validate_bpf_filter() for the interface of the capture
  statistics.py - creates StatisticsCollector and drives record_packet()
  main.py - imports CaptureConfig, CaptureEngine, GracefulCapture, check_capture_permissions, get_available_interfaces
"""

import contextlib
import math
import os
import platform
import signal
import socket
import struct
import threading
import time
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from queue import Full, Queue
from typing import TYPE_CHECKING

from scapy.config import conf
from scapy.error import Scapy_Exception
from scapy.interfaces import resolve_iface
from scapy.sendrecv import AsyncSniffer

from netanal.analyzer import extract_packet_info
from netanal.constants import (
    NPCAP_MISSING,
    CaptureDefaults,
    NpcapPaths,
    PacketSocket,
)
from netanal.exceptions import (
    CaptureError,
    CapturePermissionError,
    InvalidFilterError,
    NpcapNotFoundError,
    describe,
)
from netanal.filters import validate_bpf_filter
from netanal.models import CaptureConfig, CaptureStatistics, PacketInfo
from netanal.statistics import StatisticsCollector

if TYPE_CHECKING:
    from scapy.packet import Packet
    from scapy.supersocket import SuperSocket


class CaptureEngine:
    """
    Packet capture engine using Scapy with producer consumer pattern
    """
    def __init__(
        self,
        config: CaptureConfig,
        on_packet: Callable[[PacketInfo],
                            None] | None = None,
        queue_size: int = CaptureDefaults.QUEUE_SIZE,
    ) -> None:
        """
        Initialize capture engine with
        configuration and optional packet callback
        """
        if platform.system() == "Windows" and not _check_npcap_installed():
            raise NpcapNotFoundError(NPCAP_MISSING)

        self._config = config
        self._interface = resolve_interface(config.interface)
        bpf_filter = config.bpf_filter
        if bpf_filter and not validate_bpf_filter(bpf_filter, self._interface):
            raise InvalidFilterError(f"Invalid BPF filter: {bpf_filter}")

        self._on_packet = on_packet
        self._queue: Queue[Packet | None] = Queue(maxsize = queue_size)
        self._stats = StatisticsCollector()
        self._socket: SuperSocket | None = None
        self._sniffer: AsyncSniffer | None = None
        self._processor_thread: threading.Thread | None = None
        self._processing_error: BaseException | None = None
        self._stop_requested = False
        self._backlog_skipped = False
        self._deadline = math.inf
        self._dropped_packets = 0
        self._kernel_counts_drops = False
        self._running = False
        self._count_lock = threading.Lock()

    def _is_over(self) -> bool:
        """
        Check if the capture was asked to stop or has reached its timeout
        """
        return self._stop_requested or time.monotonic() >= self._deadline

    def _enqueue_packet(self, packet: Packet) -> None:
        """
        Callback for AsyncSniffer to enqueue captured packets
        """
        if self._is_over():
            return

        try:
            self._queue.put_nowait(packet)
        except Full:
            self._count_dropped_packet()

    def _count_dropped_packet(self) -> None:
        """
        Count a packet that was captured and will not be in the statistics
        """
        with self._count_lock:
            self._dropped_packets += 1

    def _process_packets(self) -> None:
        """
        Consumer thread that processes queued packets until the end marker
        """
        try:
            while (packet := self._queue.get()) is not None:
                if self._backlog_skipped:
                    self._count_dropped_packet()
                    continue

                info = extract_packet_info(packet)
                self._stats.record_packet(info)
                if self._on_packet:
                    self._on_packet(info)
        except BaseException as e:
            self._processing_error = e
            self.request_stop()
            self._discard_packets()

    def _discard_packets(self) -> None:
        """
        Empty the queue up to the end marker so that wait() never blocks on it
        """
        while self._queue.get() is not None:
            pass

    def start(self) -> None:
        """
        Start packet capture
        """
        if self._running:
            return

        self._socket = self._open_socket()
        self._stop_requested = False
        self._backlog_skipped = False
        self._processing_error = None
        self._running = True

        with self._count_lock:
            self._add_kernel_drops()
            self._dropped_packets = 0

        self._stats.reset()
        self._stats.start()

        self._processor_thread = threading.Thread(
            target = self._process_packets,
            daemon = True,
        )
        self._processor_thread.start()

        self._deadline = time.monotonic() + (self._config.timeout_seconds or math.inf)
        self._sniffer = AsyncSniffer(
            opened_socket = self._socket,
            prn = self._enqueue_packet,
            store = False,
            count = self._config.packet_count or 0,
        )
        self._sniffer.start()

    def _open_socket(self) -> SuperSocket:
        """
        Open the capture socket, or explain why there is no capture
        """
        on_linux = platform.system() == "Linux"
        loopback = on_linux and self._interface == conf.loopback_name
        try:
            interface = resolve_iface(self._interface)
            socket_class = interface.l2socket() if loopback else interface.l2listen()
            capture_socket = socket_class(
                iface = self._interface,
                filter = self._config.bpf_filter,
                promisc = self._config.promiscuous,
            )
            if loopback:
                with contextlib.suppress(AttributeError, OSError):
                    capture_socket.ins.setsockopt(
                        PacketSocket.LEVEL,
                        PacketSocket.IGNORE_OUTGOING,
                        1,
                    )
            return capture_socket
        except PermissionError as e:
            raise CapturePermissionError(self._explain(e)) from e
        except (OSError, ValueError, Scapy_Exception) as e:
            raise CaptureError(self._explain(e)) from e

    def _explain(self, error: Exception) -> str:
        """
        Get the message for an error that ends or prevents the capture
        """
        return f"Cannot capture on {self._interface}: {describe(error)}"

    def _add_kernel_drops(self) -> None:
        """
        Add the packets Linux had no room for since the last call, which no other
        system tells
        """
        if self._socket is None:
            return

        try:
            counters = self._socket.ins.getsockopt(
                PacketSocket.LEVEL,
                PacketSocket.STATISTICS,
                struct.calcsize(PacketSocket.STATISTICS_FORMAT),
            )
        except (AttributeError, OSError):
            self._kernel_counts_drops = False
            return
        _received, dropped = struct.unpack(PacketSocket.STATISTICS_FORMAT, counters)
        self._kernel_counts_drops = True
        self._dropped_packets += int(dropped)

    def _close_socket(self) -> None:
        """
        Close the capture socket after a last look at its drop count
        """
        with self._count_lock:
            self._add_kernel_drops()
            if self._socket is not None:
                self._socket.close()
                self._socket = None

    def request_stop(self, skip_backlog: bool = False) -> None:
        """
        Ask the running capture to end without waiting for it, and with skip_backlog
        to count the packets still queued as dropped instead of processing them
        """
        if skip_backlog:
            self._backlog_skipped = True
        self._stop_requested = True

    def stop(self) -> CaptureStatistics:
        """
        Stop packet capture and return statistics
        """
        self.request_stop()
        return self.wait()

    def wait(self) -> CaptureStatistics:
        """
        Wait for capture to complete and return statistics
        """
        self._wait_for_sniffer()
        ended = time.time()
        self._close_socket()

        if self._processor_thread and self._processor_thread.is_alive():
            self._queue.put(None)
            self._processor_thread.join()

        if self._running:
            self._stats.finish(ended)
        self._running = False

        if self._processing_error is not None:
            raise self._processing_error
        if self._sniffer and self._sniffer.exception is not None:
            error = self._sniffer.exception
            raise CaptureError(self._explain(error)) from error

        return self.statistics

    def _wait_for_sniffer(self) -> None:
        """
        Wait for the sniffer, repeating a stop that Scapy ignores until its loop runs
        """
        if self._sniffer is None or self._sniffer.thread is None:
            return

        while self._sniffer.thread.is_alive():
            if self._is_over():
                with contextlib.suppress(Scapy_Exception):
                    self._sniffer.stop(join = False)
            self._sniffer.thread.join(CaptureDefaults.POLL_INTERVAL_SECONDS)

    @property
    def interface(self) -> str:
        """
        Get the name of the interface that is captured
        """
        return self._interface

    @property
    def statistics(self) -> CaptureStatistics:
        """
        Get the statistics so far, including the number of lost packets
        """
        return replace(
            self._stats.get_statistics(),
            dropped_packets = self.dropped_packets,
        )

    @property
    def is_running(self) -> bool:
        """
        Check if capture is currently running
        """
        return self._running

    @property
    def dropped_packets(self) -> int | None:
        """
        Get count of packets lost in the Linux kernel, on a full queue, or in a
        backlog that was skipped, and None instead of a 0 that nobody can vouch for
        """
        with self._count_lock:
            self._add_kernel_drops()
            if not self._kernel_counts_drops and not self._dropped_packets:
                return None
            return self._dropped_packets


class GracefulCapture:
    """
    Context manager for graceful capture with signal handling
    """
    def __init__(self, engine: CaptureEngine) -> None:
        """
        Initialize with capture engine
        """
        self._engine = engine
        self._interrupted = False
        self._original_sigint: object = None
        self._original_sigterm: object = None

    def __enter__(self) -> CaptureEngine:
        """
        Set up signal handlers and start capture
        """
        self._interrupted = False
        self._original_sigint = None
        self._original_sigterm = None
        if threading.current_thread() is threading.main_thread():
            self._original_sigint = signal.signal(signal.SIGINT, self._handle_signal)
            self._original_sigterm = signal.signal(signal.SIGTERM, self._handle_signal)
        try:
            self._engine.start()
        except BaseException:
            self._restore_handlers()
            raise
        if self._interrupted:
            self._engine.request_stop()
        return self._engine

    def __exit__(
        self,
        exc_type: type | None,
        exc_val: Exception | None,
        exc_tb: object,
    ) -> None:
        """
        Stop capture and restore signal handlers
        """
        try:
            if self._engine.is_running:
                self._engine.stop()
        finally:
            self._restore_handlers()

    def _restore_handlers(self) -> None:
        """
        Put back the signal handlers that were active before the capture
        """
        if self._original_sigint is not None:
            signal.signal(signal.SIGINT, self._original_sigint)  # type: ignore[arg-type]
        if self._original_sigterm is not None:
            signal.signal(signal.SIGTERM, self._original_sigterm)  # type: ignore[arg-type]

    def _handle_signal(self, _signum: int, _frame: object) -> None:
        """
        End the capture on the first signal and the work on its backlog on the next
        """
        is_repeated = self._interrupted
        self._interrupted = True
        self._engine.request_stop(skip_backlog = is_repeated)


def capture_packets(
    interface: str | None = None,
    bpf_filter: str | None = None,
    count: int | None = None,
    timeout: float | None = None,
    on_packet: Callable[[PacketInfo],
                        None] | None = None,
) -> CaptureStatistics:
    """
    Convenience function to capture packets with default settings
    """
    config = CaptureConfig(
        interface = interface,
        bpf_filter = bpf_filter,
        packet_count = count,
        timeout_seconds = timeout,
    )

    engine = CaptureEngine(config = config, on_packet = on_packet)

    with GracefulCapture(engine):
        return engine.wait()


def resolve_interface(name: str | None = None) -> str:
    """
    Get the interface with the given name, or the one with the default route
    """
    try:
        return str(resolve_iface(name or conf.iface).name)
    except ValueError as e:
        raise CaptureError(f"Network interface not found: {name or 'default'}") from e


def get_available_interfaces() -> list[str]:
    """
    Get list of available network interfaces
    """
    try:
        from scapy.interfaces import get_if_list

        return list(get_if_list())
    except ImportError:
        return []


def check_capture_permissions() -> tuple[bool, str]:
    """
    Check if current user has permissions for packet capture
    """
    system = platform.system()

    if system == "Linux":
        return _check_linux_permissions()
    elif system == "Darwin":
        return _check_macos_permissions()
    elif system == "Windows":
        return _check_windows_permissions()

    return False, f"Unknown platform: {system}"


def _check_linux_permissions() -> tuple[bool, str]:
    """
    Check Linux permissions for packet capture by testing raw socket creation
    """
    if os.geteuid() == 0:
        return True, "Running as root"

    try:
        sock = socket.socket(
            socket.AF_PACKET,
            socket.SOCK_RAW,
            socket.htons(0x0003),
        )
        sock.close()
        return True, "Has CAP_NET_RAW capability"
    except PermissionError:
        return False, "Requires root or CAP_NET_RAW capability"
    except OSError as e:
        return False, f"Socket error: {e}"


def _check_macos_permissions() -> tuple[bool, str]:
    """
    Check macOS permissions for packet capture by testing BPF device access
    """
    if os.geteuid() == 0:
        return True, "Running as root"

    bpf_devices = Path("/dev").glob("bpf*")
    for device in bpf_devices:
        if os.access(str(device), os.R_OK | os.W_OK):
            return True, f"Has access to {device}"

    return False, "Requires root or access to /dev/bpf* (install Wireshark for ChmodBPF)"


def _check_windows_permissions() -> tuple[bool, str]:
    """
    Check Windows permissions for packet capture
    """
    npcap_installed = _check_npcap_installed()

    if not npcap_installed:
        return False, NPCAP_MISSING

    is_admin = _check_windows_admin()

    if not is_admin:
        return False, "Requires Administrator privileges"

    return True, "Running as Administrator with Npcap"


def _check_npcap_installed() -> bool:
    """
    Check if Npcap DLL exists on Windows
    """
    npcap_paths = [NpcapPaths.SYSTEM32, NpcapPaths.SYSWOW64]
    return any(Path(p).exists() for p in npcap_paths)


def _check_windows_admin() -> bool:
    """
    Check if running as Administrator on Windows
    """
    try:
        import ctypes

        return ctypes.windll.shell32.IsUserAnAdmin() != 0  # type: ignore[attr-defined,no-any-return]
    except (AttributeError, OSError):
        return False


__all__ = [
    "CaptureConfig",
    "CaptureEngine",
    "GracefulCapture",
    "capture_packets",
    "check_capture_permissions",
    "get_available_interfaces",
    "resolve_interface",
]
