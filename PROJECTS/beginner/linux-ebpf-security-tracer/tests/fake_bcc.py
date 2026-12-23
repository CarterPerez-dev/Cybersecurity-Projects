"""
©AngelaMos | 2026
fake_bcc.py
"""
from __future__ import annotations

import ctypes
import signal
from collections import deque
from collections.abc import Callable, Sequence
from typing import Any

from src.processor import RawEvent


SAMPLE_CALLBACK = ctypes.CFUNCTYPE(
    ctypes.c_int,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_int,
)


class FakeBPF:
    """
    Stands in for bcc.BPF and drains its ring the way libbpf does
    """
    loaded: list[FakeBPF] = []
    submitted: list[tuple[str, RawEvent]] = []

    def __init__(self, text: str, cflags: Sequence[str] = ()) -> None:
        """
        Queue every submitted record whose syscall this program hooks
        """
        self.text = text
        self.cflags = list(cflags)
        self.records = deque(
            record for syscall, record in self.submitted
            if f"sys_enter_{syscall})" in text
        )
        self.loaded.append(self)

    def __getitem__(self, name: str) -> FakeBPF:
        """
        Return the ring, which is the only map the programs declare
        """
        return self

    def open_ring_buffer(self, callback: Callable[..., Any]) -> None:
        """
        Register the consumer behind the same C callback BCC uses
        """
        def deliver(ctx: Any, data: Any, size: int) -> int:
            result = callback(ctx, data, size)
            return result if isinstance(result, int) else 0

        self._deliver = SAMPLE_CALLBACK(deliver)

    def ring_buffer_poll(self, timeout: int) -> None:
        """
        Deliver records until the ring is empty or the consumer declines
        """
        while self.records:
            record = self.records.popleft()
            if self._deliver(
                    None,
                    ctypes.addressof(record),
                    ctypes.sizeof(record),
            ) < 0:
                return

        if not any(bpf.records for bpf in self.loaded):
            signal.raise_signal(signal.SIGINT)

    def cleanup(self) -> None:
        """
        Match the bcc.BPF interface
        """
