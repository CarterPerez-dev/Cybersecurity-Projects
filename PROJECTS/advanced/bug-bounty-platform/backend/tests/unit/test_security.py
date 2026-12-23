"""
©AngelaMos | 2026
test_security.py
"""

import asyncio
import threading
from collections.abc import Callable
from typing import Any

import argon2
import pytest

from config import PASSWORD_HASHING_THREADS
from core.security import (
    hash_password,
    verify_password,
    verify_password_with_timing_safety,
)


PASSWORD = "TestPass123"

REQUESTS = 4


class Gauge:
    """
    Counts how many of the watched calls run at the same moment
    """
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.running = 0
        self.peak = 0

    def watch(self, function: Callable[..., Any]) -> Callable[..., Any]:
        def watched(*args: Any, **kwargs: Any) -> Any:
            with self.lock:
                self.running += 1
                self.peak = max(self.peak, self.running)
            try:
                return function(*args, **kwargs)
            finally:
                with self.lock:
                    self.running -= 1

        return watched


@pytest.fixture
def argon2_calls(monkeypatch: pytest.MonkeyPatch) -> Gauge:
    """
    Gauge on the two calls that allocate the memory of a hash
    """
    gauge = Gauge()
    for name in ("hash", "verify"):
        original = getattr(argon2.PasswordHasher, name)
        monkeypatch.setattr(argon2.PasswordHasher, name, gauge.watch(original))
    return gauge


@pytest.mark.asyncio
async def test_password_work_queues_up_instead_of_running_all_at_once(
    argon2_calls: Gauge,
):
    """
    Sign-ups, logins and logins with an unknown address share the same few threads
    """
    stored = await hash_password(PASSWORD)

    await asyncio.gather(
        *[hash_password(PASSWORD) for _ in range(REQUESTS)],
        *[verify_password(PASSWORD,
                          stored) for _ in range(REQUESTS)],
        *[verify_password_with_timing_safety(PASSWORD,
                                             None) for _ in range(REQUESTS)],
    )

    assert argon2_calls.peak == PASSWORD_HASHING_THREADS
