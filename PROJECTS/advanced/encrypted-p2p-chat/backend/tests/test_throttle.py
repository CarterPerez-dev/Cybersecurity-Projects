"""
©AngelaMos | 2026
test_throttle.py

Tests for Throttle, with times that the tests make up

Tests:
  A burst is free, and after it every action waits longer than the last
  Whoever waits as told acts at the steady rate
  A pause brings back the whole burst, but never more

Connects to:
  throttle.py - the class under test
"""

import pytest

from app.core.throttle import Throttle


def test_a_burst_is_free_and_then_every_action_waits_longer() -> None:
    throttle = Throttle(burst = 3, per_second = 10)

    delays = [throttle.delay(now = 50.0) for _ in range(6)]

    assert delays == pytest.approx([0, 0, 0, 0.1, 0.2, 0.3])


def test_waiting_as_told_keeps_the_steady_rate() -> None:
    throttle = Throttle(burst = 3, per_second = 10)
    now = 0.0

    for _ in range(103):
        now += throttle.delay(now)

    assert now == pytest.approx(10.0)


def test_a_pause_earns_the_burst_back_but_never_more() -> None:
    throttle = Throttle(burst = 3, per_second = 10)
    for _ in range(3):
        throttle.delay(now = 0.0)

    delays = [throttle.delay(now = 3600.0) for _ in range(4)]

    assert delays == pytest.approx([0, 0, 0, 0.1])
