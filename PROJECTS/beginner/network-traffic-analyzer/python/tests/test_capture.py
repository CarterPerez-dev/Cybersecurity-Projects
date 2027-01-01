"""
ⒸAngelaMos | 2026
test_capture.py

Tests for the capture engine and its signal handling

Every capture runs on the real engine and Scapy's real sniffing loop, with
prepared frames. The tests cover how a capture starts, how it ends (count,
timeout, signal, stop(), or a failing callback), and that the results survive
each of those endings but the last, where the caller gets the error instead.

Tests:
  TestCaptureStarts - the engine opens the socket its configuration asks for
  TestCaptureCannotStart - the exception for each reason why a capture cannot start
  TestCaptureEnds - timeouts, signals, and callback errors end the capture
  TestNothingIsLost - every captured frame reaches the statistics or is counted
  TestSignalHandlers - the handler does not block, and the previous ones come back

Connects to:
  capture.py - imports CaptureEngine, GracefulCapture, capture_packets, check_capture_permissions under test
  conftest.py - provides the replay fixture
  exceptions.py - imports the exceptions a capture can raise
  models.py - imports CaptureConfig
  replay.py - imports FrameSocket, InterfaceIsDown, HTTPS_FRAME, and LINK
"""

import itertools
import os
import platform
import signal
import socket
import struct
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from scapy.layers.inet import TCP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether

from netanal.capture import (
    CaptureEngine,
    GracefulCapture,
    capture_packets,
    check_capture_permissions,
)
from netanal.exceptions import (
    CaptureError,
    CapturePermissionError,
    InvalidFilterError,
    NpcapNotFoundError,
)
from netanal.models import CaptureConfig
from tests.replay import HTTPS_FRAME, LINK, FrameSocket, InterfaceIsDown


SAFETY_TIMEOUT = 5.0
PROMPT = 2.0
BACKLOG = 50
OVERFLOW = 10


def wait_until(condition):
    """
    Wait for something another thread does, but never so long that the tests hang
    """
    give_up = time.monotonic() + SAFETY_TIMEOUT
    while not condition() and time.monotonic() < give_up:
        time.sleep(0.001)


@pytest.fixture
def backlog(replay):
    """
    Build an engine that calls a function once its queue is full and the rest dropped
    """
    def build(when_full, delay):
        """
        Prepare the frames and an engine whose callback holds up the queue
        """
        holding = threading.Event()

        def frames():
            """
            Yield one frame, and the others once the callback is busy with it
            """
            yield HTTPS_FRAME
            holding.wait(SAFETY_TIMEOUT)
            yield from [HTTPS_FRAME] * (BACKLOG + OVERFLOW)

        def hold_up_the_queue(_packet):
            """
            Keep the first packet until the queue has overflowed, then call when_full
            """
            if not holding.is_set():
                holding.set()
                wait_until(lambda: engine.dropped_packets == OVERFLOW)
                when_full()
            time.sleep(delay)

        replay(frames())
        engine = CaptureEngine(
            CaptureConfig(timeout_seconds = SAFETY_TIMEOUT),
            on_packet = hold_up_the_queue,
            queue_size = BACKLOG,
        )
        return engine

    return build


@pytest.fixture
def default_handlers():
    """
    Run a test with the signal handlers a fresh Python process has
    """
    previous = {
        signal.SIGINT: signal.signal(signal.SIGINT,
                                     signal.default_int_handler),
        signal.SIGTERM: signal.signal(signal.SIGTERM,
                                      signal.SIG_DFL),
    }
    yield
    for signum, handler in previous.items():
        signal.signal(signum, handler)


class CountingInput(socket.socket):
    """
    Socket that says how many packets found no room since it was last asked
    """
    losses = iter(())

    def getsockopt(self, *_option):
        """
        Hand out the two counters of a packet socket, received and dropped
        """
        return struct.pack("II", 0, next(self.losses, 0))


class CountingSocket(FrameSocket):
    """
    Capture socket that counts its losses like the one of Linux
    """
    def __init__(self, **options):
        """
        Put the counting socket in the place of the plain one
        """
        super().__init__(**options)
        self.ins = CountingInput(fileno = self.ins.detach())


class InterruptedWhileOpening(FrameSocket):
    """
    Capture socket whose opening is interrupted by Ctrl+C
    """
    def __init__(self, **options):
        """
        Send SIGINT before the socket is ready
        """
        os.kill(os.getpid(), signal.SIGINT)
        time.sleep(0.2)
        super().__init__(**options)


class TestCaptureStarts:
    """
    Tests for the socket a capture opens
    """
    def test_opens_what_the_configuration_asks_for(self, replay):
        """
        Verify interface, filter, and promiscuous mode reach the socket
        """
        replay([HTTPS_FRAME])
        config = CaptureConfig(
            interface = "lo",
            bpf_filter = "tcp port 443",
            packet_count = 1,
            promiscuous = False,
        )

        engine = CaptureEngine(config)
        engine.start()
        engine.wait()

        assert FrameSocket.opened_with == {
            "iface": "lo",
            "filter": "tcp port 443",
            "promisc": False,
        }

    def test_default_interface_is_known_before_the_capture(self, replay):
        """
        Verify the engine names the one interface it opens without a choice
        """
        replay([HTTPS_FRAME])
        engine = CaptureEngine(CaptureConfig(packet_count = 1))
        interface = engine.interface
        engine.start()
        engine.wait()

        assert interface
        assert FrameSocket.opened_with["iface"] == interface


class TestCaptureCannotStart:
    """
    Tests for the exceptions that explain why there is no capture
    """
    def test_unknown_interface(self):
        """
        Verify a mistyped interface is named in the error
        """
        with pytest.raises(CaptureError, match = "nosuchif0"):
            capture_packets(interface = "nosuchif0", count = 1)

    def test_invalid_filter(self, replay):
        """
        Verify a filter that does not compile is rejected on every platform
        """
        replay([HTTPS_FRAME])

        with pytest.raises(InvalidFilterError, match = "tcp port foobar"):
            capture_packets(interface = "lo", bpf_filter = "tcp port foobar", count = 1)

        assert FrameSocket.opened_with is None

    @pytest.mark.skipif(
        platform.system() != "Linux" or check_capture_permissions()[0],
        reason = "this user may capture",
    )
    def test_missing_permission(self):
        """
        Verify a refused raw socket is a permission error
        """
        with pytest.raises(CapturePermissionError):
            capture_packets(interface = "lo", count = 1)

    def test_missing_npcap(self, monkeypatch):
        """
        Verify Windows without Npcap gets an error that says so
        """
        monkeypatch.setattr(platform, "system", lambda: "Windows")

        with pytest.raises(NpcapNotFoundError, match = r"npcap\.com"):
            capture_packets(count = 1)

    def test_socket_error(self, replay):
        """
        Verify a failed start leaves an engine that is not running
        """
        replay([], source = InterfaceIsDown)
        engine = CaptureEngine(CaptureConfig(interface = "lo"))
        threads = threading.active_count()

        with pytest.raises(CaptureError, match = "lo: Network is down"):
            engine.start()

        assert not engine.is_running
        assert threading.active_count() == threads


class TestCaptureEnds:
    """
    Tests for the ways a capture can end
    """
    def test_timeout(self, replay):
        """
        Verify a timeout ends the capture and keeps its packets
        """
        replay(itertools.repeat(HTTPS_FRAME), interval = 0.01)
        started = time.monotonic()

        stats = capture_packets(timeout = 0.5)

        assert 0.5 <= time.monotonic() - started < PROMPT
        assert stats.total_packets > 0

    @pytest.mark.parametrize("signum", [signal.SIGINT, signal.SIGTERM])
    def test_signal_returns_the_statistics(self, replay, signum):
        """
        Verify a signal ends the capture and the caller still gets the results
        """
        replay(itertools.repeat(HTTPS_FRAME))
        seen = itertools.count(1)

        def interrupt_at_fifty(_packet):
            """
            Send the signal while the fiftieth packet is processed
            """
            if next(seen) == 50:
                os.kill(os.getpid(), signum)

        stats = capture_packets(
            timeout = SAFETY_TIMEOUT,
            on_packet = interrupt_at_fifty
        )

        assert stats.total_packets >= 50
        assert stats.duration_seconds < PROMPT

    def test_signal_while_the_socket_opens(self, replay):
        """
        Verify a signal that arrives before the first packet is not lost
        """
        replay(itertools.repeat(HTTPS_FRAME), source = InterruptedWhileOpening)

        stats = capture_packets(timeout = SAFETY_TIMEOUT)

        assert stats.duration_seconds < PROMPT

    def test_callback_error_reaches_the_caller(self, replay):
        """
        Verify a failing callback ends the capture with its own error
        """
        replay(itertools.repeat(HTTPS_FRAME))

        def fail(_packet):
            raise LookupError("callback failed")

        with pytest.raises(LookupError, match = "callback failed"):
            capture_packets(timeout = SAFETY_TIMEOUT, on_packet = fail)

    def test_engine_can_capture_again(self, replay):
        """
        Verify a stopped engine starts the next capture from zero
        """
        engine = CaptureEngine(CaptureConfig(packet_count = 5))

        for _ in range(2):
            replay([HTTPS_FRAME] * 5)
            engine.stop()
            engine.start()
            assert engine.wait().total_packets == 5
            assert not engine.is_running

    def test_late_signal_does_not_end_the_next_capture(self, replay):
        """
        Verify a signal after the last packet is not kept for the engine's next run
        """
        engine = CaptureEngine(CaptureConfig(packet_count = 5))

        for _ in range(2):
            replay([HTTPS_FRAME] * 5)
            with GracefulCapture(engine) as capture:
                assert capture.wait().total_packets == 5
                signal.raise_signal(signal.SIGINT)

    def test_time_spent_on_the_backlog_is_not_capture_time(self, replay):
        """
        Verify a slow callback does not stretch the duration
        """
        replay([HTTPS_FRAME] * 100)
        started = time.monotonic()

        stats = capture_packets(count = 100, on_packet = lambda _: time.sleep(0.01))

        assert time.monotonic() - started >= 1.0
        assert stats.duration_seconds < 0.5


class TestNothingIsLost:
    """
    Tests that captured frames reach the statistics or are counted as dropped
    """
    def test_packets_that_find_the_queue_full_are_counted(self, replay):
        """
        Verify received and dropped packets add up to what was captured
        """
        replay([HTTPS_FRAME] * 400)
        engine = CaptureEngine(
            CaptureConfig(packet_count = 400),
            on_packet = lambda _: time.sleep(0.01),
            queue_size = 5,
        )
        engine.start()

        stats = engine.wait()

        assert stats.dropped_packets > 0
        assert stats.total_packets + stats.dropped_packets == 400

    def test_losses_that_the_system_does_not_count_are_unknown(self, replay):
        """
        Verify there is no reassuring zero from a socket that cannot count
        """
        replay([HTTPS_FRAME] * 3)

        stats = capture_packets(count = 3)

        assert (stats.total_packets, stats.dropped_packets) == (3, None)

    @pytest.mark.parametrize("dropped", [0, 7])
    def test_losses_in_the_kernel_are_counted_once(self, replay, monkeypatch, dropped):
        """
        Verify a zero that the kernel vouches for is shown, and each loss added once
        """
        before_the_capture = 100
        monkeypatch.setattr(
            CountingInput,
            "losses",
            iter([before_the_capture,
                  dropped])
        )
        replay([HTTPS_FRAME] * 3, source = CountingSocket)

        assert capture_packets(count = 3).dropped_packets == dropped

    def test_wait_counts_packets_still_queued(self, replay):
        """
        Verify a callback slower than the traffic loses no packets
        """
        replay([HTTPS_FRAME] * 300)

        stats = capture_packets(count = 300, on_packet = lambda _: time.sleep(0.001))

        assert stats.total_packets == 300

    def test_stop_counts_packets_still_queued(self, backlog):
        """
        Verify stop() processes what was captured before it was called
        """
        full = threading.Event()
        engine = backlog(when_full = full.set, delay = 0.01)
        engine.start()
        full.wait(SAFETY_TIMEOUT)

        stats = engine.stop()

        assert stats.total_packets == 1 + BACKLOG
        assert stats.dropped_packets == OVERFLOW

    def test_second_signal_counts_the_backlog_as_dropped(self, backlog):
        """
        Verify a second signal ends the work on the queue and says what was left in it
        """
        def interrupt_twice():
            os.kill(os.getpid(), signal.SIGINT)
            os.kill(os.getpid(), signal.SIGTERM)

        engine = backlog(when_full = interrupt_twice, delay = 0.1)
        started = time.monotonic()

        with GracefulCapture(engine) as capture:
            stats = capture.wait()

        assert time.monotonic() - started < PROMPT
        assert stats.total_packets < BACKLOG
        assert stats.total_packets + stats.dropped_packets == 1 + BACKLOG + OVERFLOW

    def test_every_frame_counts_towards_the_packet_limit(self, replay):
        """
        Verify a limit of N frames reports N packets, whatever they carry
        """
        ipv6 = bytes(LINK / IPv6(dst = "2001:db8::2") / TCP())
        lldp = bytes(Ether(type = 0x88CC) / (b"\x00" * 46))
        replay([HTTPS_FRAME, ipv6, lldp] * 4)

        assert capture_packets(count = 12).total_packets == 12


class TestSignalHandlers:
    """
    Tests for the handler of a capture and the ones that were active before it
    """
    def test_second_signal_can_interrupt_the_first(self, monkeypatch):
        """
        Verify a signal at any point inside the handler does not block it
        """
        engine = CaptureEngine(CaptureConfig())
        monkeypatch.setattr(engine, "start", lambda: None)
        handled = threading.Event()

        with GracefulCapture(engine):
            handler = signal.getsignal(signal.SIGINT)

            def interrupt(*_trace_event):
                """
                Call the handler again, at whatever step the first call has reached
                """
                handler(signal.SIGTERM, None)
                return interrupt

            def handle_signal():
                """
                Call the handler, and interrupt it at each of its steps
                """
                sys.settrace(interrupt)
                handler(signal.SIGINT, None)
                sys.settrace(None)
                handled.set()

            threading.Thread(target = handle_signal, daemon = True).start()

            assert handled.wait(PROMPT)

    @pytest.mark.usefixtures("default_handlers")
    def test_restored_after_a_capture(self, replay):
        """
        Verify the host program handles signals as before once capture ends
        """
        replay([HTTPS_FRAME])

        capture_packets(count = 1)

        assert signal.getsignal(signal.SIGINT) is signal.default_int_handler
        assert signal.getsignal(signal.SIGTERM) is signal.SIG_DFL

    @pytest.mark.usefixtures("default_handlers")
    def test_left_alone_outside_of_the_main_thread(self, replay):
        """
        Verify a program can capture in a worker thread, where Python allows no handler
        """
        engine = CaptureEngine(CaptureConfig(packet_count = 1))
        capture = GracefulCapture(engine)
        seen = []

        def run():
            """
            Capture one packet and note the handler that is active meanwhile
            """
            replay([HTTPS_FRAME])
            with capture:
                seen.append(signal.getsignal(signal.SIGINT))
                return engine.wait().total_packets

        in_main_thread = run()
        with ThreadPoolExecutor() as pool:
            in_worker_thread = pool.submit(run).result(SAFETY_TIMEOUT)

        assert (in_main_thread, in_worker_thread) == (1, 1)
        assert seen[0] is not signal.default_int_handler
        assert seen[1] is signal.default_int_handler

    @pytest.mark.usefixtures("default_handlers")
    def test_restored_when_the_capture_cannot_start(self, monkeypatch):
        """
        Verify a failed start leaves no handler behind
        """
        engine = CaptureEngine(CaptureConfig())

        def fail():
            raise OSError("no more threads")

        monkeypatch.setattr(engine, "start", fail)

        with pytest.raises(OSError, match = "no more threads"), GracefulCapture(engine):
            pass

        assert signal.getsignal(signal.SIGTERM) is signal.SIG_DFL
