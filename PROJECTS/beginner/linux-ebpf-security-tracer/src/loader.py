"""
©AngelaMos | 2026
loader.py

Compiles the probes with BCC and passes their events to a callback

common.c and the selected tracers become one C program, because events keep
their order only within one ring buffer. poll() runs until SIGINT or SIGTERM, or
until the callback raises OSError or SystemExit. Such an exception cannot pass
through libbpf, which is C code, so poll() raises it again after the cleanup.

Key exports:
  TracerLoader - load() attaches the probes, poll() delivers their events
  check_privileges(), check_kernel_version() - Demand root and Linux 5.8
  build_program(), compiler_flags() - C text, and the values compiled into it

Connects to:
  main.py - runs the checks, then load() and poll()
  config.py - ring buffer size, poll timeout and oldest supported kernel
  common.c, *_tracer.c - the text of the program
"""
from __future__ import annotations

import os
import signal
import sys
from collections.abc import Callable
from typing import Any

from .config import (
    EBPF_DIR,
    MIN_KERNEL_MAJOR,
    MIN_KERNEL_MINOR,
    POLL_TIMEOUT_MS,
    RING_BUFFER_BYTES,
    RING_CONTINUE,
    RING_STOP,
    TracerType,
)


COMMON_FILE = "common.c"

TRACER_FILES: dict[str,
                   str] = {
                       "process": "process_tracer.c",
                       "file": "file_tracer.c",
                       "network": "network_tracer.c",
                       "privilege": "privilege_tracer.c",
                       "system": "system_tracer.c",
                   }


def check_privileges() -> None:
    """
    Verify the process has root privileges
    """
    if os.geteuid() != 0:
        sys.stderr.write(
            "Error: eBPF tracing requires root privileges.\n"
            "Run with: sudo .venv/bin/ebpf-tracer\n"
        )
        sys.exit(1)


def check_kernel_version() -> None:
    """
    Verify the kernel version supports ring buffers
    """
    release = os.uname().release
    parts = release.split(".")
    major = int(parts[0])
    minor = int(parts[1].split("-")[0])

    if (major < MIN_KERNEL_MAJOR or
        (major == MIN_KERNEL_MAJOR and minor < MIN_KERNEL_MINOR)):
        sys.stderr.write(
            f"Error: Kernel {release} detected. "
            f"Requires {MIN_KERNEL_MAJOR}."
            f"{MIN_KERNEL_MINOR}+ for ring buffer.\n"
        )
        sys.exit(1)


def _resolve_tracers(
    tracer_type: TracerType,
) -> list[str]:
    """
    Determine which tracer files to load
    """
    if tracer_type == "all":
        return list(TRACER_FILES.keys())
    return [tracer_type]


def build_program(tracer_type: TracerType) -> str:
    """
    Join the shared code and the selected tracers into one C program
    """
    filenames = [COMMON_FILE]
    filenames += [TRACER_FILES[name] for name in _resolve_tracers(tracer_type)]
    return "\n".join((EBPF_DIR / name).read_text() for name in filenames)


def compiler_flags() -> list[str]:
    """
    Give the C program its ring size and the identity of the tracer
    """
    pid_namespace = os.stat("/proc/self/ns/pid")
    return [
        f"-DRING_PAGES={RING_BUFFER_BYTES // os.sysconf('SC_PAGE_SIZE')}",
        f"-DTRACER_TGID={os.getpid()}",
        f"-DTRACER_PIDNS_DEV={pid_namespace.st_dev}",
        f"-DTRACER_PIDNS_INO={pid_namespace.st_ino}",
    ]


class TracerLoader:
    """
    Loads and manages eBPF programs via BCC
    """
    def __init__(
        self,
        tracer_type: TracerType,
        callback: Callable[...,
                           None],
    ) -> None:
        """
        Initialize the loader with tracer selection
        """
        self._bpf: Any = None
        self._tracer_type = tracer_type
        self._callback = callback
        self._running = False
        self._output_failure: BaseException | None = None

    def load(self) -> None:
        """
        Compile and load all selected eBPF programs
        """
        try:
            from bcc import BPF  # type: ignore[import-untyped]
        except ModuleNotFoundError:
            sys.stderr.write(
                "Error: The BCC Python bindings are not available here.\n"
                "Install them with: ./install.sh\n"
            )
            sys.exit(1)

        self._bpf = BPF(
            text = build_program(self._tracer_type),
            cflags = compiler_flags(),
        )
        self._bpf["events"].open_ring_buffer(self._deliver)

    def _deliver(self, ctx: Any, data: Any, size: int) -> int:
        """
        Pass on one record and tell libbpf whether to send the next
        """
        try:
            self._callback(ctx, data, size)
        except (OSError, SystemExit) as failure:
            self._output_failure = failure
            self._running = False
        return RING_CONTINUE if self._running else RING_STOP

    def poll(self) -> None:
        """
        Start polling the ring buffer for events
        """
        self._running = True
        original_sigint = signal.getsignal(signal.SIGINT)
        original_sigterm = signal.getsignal(signal.SIGTERM)

        def _handle_stop(signum: int, frame: Any) -> None:
            """
            Tell poll() to stop after the current event
            """
            self._running = False

        signal.signal(signal.SIGINT, _handle_stop)
        signal.signal(signal.SIGTERM, _handle_stop)

        try:
            while self._running:
                self._bpf.ring_buffer_poll(timeout = POLL_TIMEOUT_MS)
        finally:
            signal.signal(signal.SIGINT, original_sigint)
            signal.signal(signal.SIGTERM, original_sigterm)
            self.cleanup()

        if self._output_failure is not None:
            raise self._output_failure

    def cleanup(self) -> None:
        """
        Detach all eBPF programs and free resources
        """
        if self._bpf is not None:
            self._bpf.cleanup()
            self._bpf = None
