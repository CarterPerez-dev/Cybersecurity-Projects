"""
©AngelaMos | 2026
test_security.py

Tests for hashing passwords and for reading the hashes that are stored

Argon2 takes 64 MiB for each hash, so a burst of logins must not hash all
passwords at once. Gauge counts how many calls to argon2.PasswordHasher
overlap, the class that pwdlib uses for the work.

Tests:
  Sign-ups, logins and logins with an unknown address share the threads
  A hash that cannot be read fails the login and leaves a line in the log
  An error with another cause is not taken for a wrong password

Connects to:
  security.py - the three functions that hash or verify a password
  config.py - PASSWORD_HASHING_THREADS, the number of threads
"""

import asyncio
import threading
from collections.abc import Callable
from typing import Any

import argon2
import pytest
from structlog.testing import capture_logs

from config import PASSWORD_HASHING_THREADS
from core.security import (
    DUMMY_HASH,
    hash_password,
    verify_password,
    verify_password_with_timing_safety,
)


PASSWORD = "TestPass123"

REQUESTS = 4

NOT_READABLE = [
    pytest.param("",
                 id = "empty"),
    pytest.param("not a hash",
                 id = "something else"),
    pytest.param(DUMMY_HASH.rpartition("$")[0],
                 id = "without its last part"),
]


class Gauge:
    """
    Counts how many of the watched calls run at the same moment
    """
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.running = 0
        self.peak = 0

    def watch(self, function: Callable[..., Any]) -> Callable[..., Any]:
        """
        Wrap a function so that its calls are counted while they run
        """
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


@pytest.mark.asyncio
@pytest.mark.parametrize("stored", NOT_READABLE)
async def test_unreadable_hash_is_a_failed_login_and_a_line_in_the_log(stored: str):
    """
    The account stays closed until somebody repairs it, and only the log says why
    """
    with capture_logs() as lines:
        result = await verify_password(PASSWORD, stored)

    assert result == (False, None)
    assert [line["event"] for line in lines] == ["password_hash_not_usable"]
    assert all(line["reason"] for line in lines)
    assert not stored or stored not in str(lines)


@pytest.mark.asyncio
async def test_wrong_password_is_nothing_for_the_log():
    """
    People mistype their password every day
    """
    with capture_logs() as lines:
        result = await verify_password(f"{PASSWORD}4", DUMMY_HASH)

    assert result == (False, None)
    assert not lines


@pytest.mark.asyncio
async def test_failure_of_the_server_is_not_a_wrong_password(
    monkeypatch: pytest.MonkeyPatch,
):
    """
    A login that could not be checked has to end in a 500, which somebody looks into
    """
    def run_out_of_memory(*_: Any) -> None:
        raise MemoryError

    monkeypatch.setattr(argon2.PasswordHasher, "verify", run_out_of_memory)

    with pytest.raises(MemoryError):
        await verify_password(PASSWORD, DUMMY_HASH)
