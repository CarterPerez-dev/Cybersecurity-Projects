"""
©AngelaMos | 2026
test_rate_limit_scanner.py

Tests for the rate limit scanner

FixedWindow and TokenBucket are limiters that run on the fake clock. A
client_key that believes X-Forwarded-For, or counts every spelling of a URL
on its own, makes one that can be bypassed. The tests with random timing use
a fixed seed.

Tests:
  RateLimitScanner - limits that are enforced, announced, or missing
  TestBypass - finds real bypasses, and hardly ever takes a refill for one

Connects to:
  rate_limit_scanner.py - the scanner under test
  fake_target.py - Clock and FakeTarget
  conftest.py - clock and target
"""

import random
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field

import pytest
import requests

from scanners import RateLimitScanner, ScanInconclusiveError
from schemas.test_result_schemas import TestResultCreate as ScanResult
from tests.fake_target import (
    Answer,
    Clock,
    FakeTarget,
    SentRequest,
    answer,
)


ClientKey = Callable[[SentRequest], str]


def one_client(_: SentRequest) -> str:
    """
    Recognize the scanner no matter what it sends
    """
    return "scanner"


def forwarded_address(request: SentRequest) -> str:
    """
    Believe the X-Forwarded-For header
    """
    return request.headers.get("X-Forwarded-For", "scanner")


def raw_url(request: SentRequest) -> str:
    """
    Count every spelling of a URL on its own
    """
    return request.url


@dataclass
class FixedWindow:
    """
    Limiter that starts counting anew when a window ends
    """

    clock: Clock
    limit: int
    seconds: float
    client_key: ClientKey = one_client
    announces: bool = False
    tells_when_to_retry: bool = True
    counts: Counter[tuple[str, int]] = field(default_factory = Counter)

    def __call__(self, request: SentRequest) -> Answer:
        window = int(self.clock.now // self.seconds)
        key = (self.client_key(request), window)
        self.counts[key] += 1
        used = self.counts[key]
        headers = {}

        if self.announces:
            headers["X-RateLimit-Limit"] = str(self.limit)
            headers["X-RateLimit-Remaining"] = str(max(0, self.limit - used))

        if used <= self.limit:
            return 200, headers, "{}"

        if self.tells_when_to_retry:
            left = self.seconds - self.clock.now % self.seconds
            headers["Retry-After"] = str(int(left) + 1)

        return 429, headers, "{}"


@dataclass
class TokenBucket:
    """
    Limiter that lets single requests through again at a steady pace
    """

    clock: Clock
    size: int
    per_second: float
    level: float = field(init = False)
    updated: float = field(init = False)

    def __post_init__(self) -> None:
        self.level = self.size
        self.updated = self.clock.now

    def __call__(self, _: SentRequest) -> Answer:
        refill = (self.clock.now - self.updated) * self.per_second
        self.level = min(self.size, self.level + refill)
        self.updated = self.clock.now

        if self.level < 1:
            return 429, {}, "{}"

        self.level -= 1
        return 200, {}, "{}"


def scan(max_requests: int = 50) -> ScanResult:
    """
    Run the rate limit test
    """
    return RateLimitScanner(
        "http://target.test/api/users",
        max_requests = max_requests,
    ).scan()


@pytest.mark.parametrize("limit", [3, 5, 10, 30])
@pytest.mark.parametrize("seconds", [60, 300])
@pytest.mark.parametrize("announces", [True, False])
@pytest.mark.parametrize("tells_when_to_retry", [True, False])
def test_enforced_limit_is_reported_as_enforced(
    clock: Clock,
    target: FakeTarget,
    limit: int,
    seconds: int,
    announces: bool,
    tells_when_to_retry: bool,
) -> None:
    target.handler = FixedWindow(
        clock,
        limit,
        seconds,
        announces = announces,
        tells_when_to_retry = tells_when_to_retry,
    )

    result = scan()

    assert result.status == "safe"
    assert f"enforced after {limit} requests" in result.details
    assert "14 of 14 bypass techniques" in result.details


@pytest.mark.usefixtures("target")
def test_absent_limit_is_reported_with_what_was_sent() -> None:
    result = scan()

    assert (result.status, result.severity) == ("vulnerable", "medium")
    assert "50 requests" in result.details
    assert "HTTP 200" in result.details


@pytest.mark.usefixtures("target")
def test_a_few_requests_do_not_prove_that_a_limit_is_absent() -> None:
    with pytest.raises(ScanInconclusiveError, match = "10 requests"):
        scan(max_requests = 10)


def test_announced_limit_out_of_reach_is_not_called_unenforced(
    clock: Clock,
    target: FakeTarget,
) -> None:
    target.handler = FixedWindow(clock, 100, 60, announces = True)

    result = scan()

    assert result.status == "safe"
    assert "limit of 100" in result.details
    assert "50 requests" in result.details


def test_announced_limit_without_effect_is_reported(target: FakeTarget) -> None:
    target.handler = answer(200, **{"X-RateLimit-Limit": "5"})

    result = scan()

    assert (result.status, result.severity) == ("vulnerable", "medium")
    assert "limit of 5" in result.details


def test_block_without_a_429_gets_no_verdict(target: FakeTarget) -> None:
    target.handler = lambda _: (503 if len(target.sent) > 10 else 200, {}, "{}")

    with pytest.raises(ScanInconclusiveError, match = "503 after 10 requests"):
        scan()


def test_target_that_is_already_limited_gets_no_verdict(target: FakeTarget) -> None:
    target.handler = answer(429)

    with pytest.raises(ScanInconclusiveError):
        scan()


class TestBypass:
    """
    Ways around a limiter that has started to refuse requests
    """
    @pytest.mark.parametrize("limit", [1, 2, 8, 30])
    def test_trusted_forwarded_header_is_found(
        self,
        clock: Clock,
        target: FakeTarget,
        limit: int,
    ) -> None:
        target.handler = FixedWindow(clock, limit, 60, client_key = forwarded_address)

        result = scan()

        assert (result.status, result.severity) == ("vulnerable", "high")
        assert "X-Forwarded-For" in result.details

    def test_limiter_that_counts_spellings_apart_is_found(
        self,
        clock: Clock,
        target: FakeTarget,
    ) -> None:
        target.handler = FixedWindow(clock, 5, 60, client_key = raw_url)

        result = scan()

        assert (result.status, result.severity) == ("vulnerable", "high")
        assert "http://target.test/api/users//" in result.details

    def test_unlimited_error_page_is_not_a_bypass(
        self,
        clock: Clock,
        target: FakeTarget,
    ) -> None:
        limiter = FixedWindow(clock, 8, 60)
        error_page = answer(200, "<h1>Not Found</h1>", **{"Content-Type": "text/html"})

        def handler(request: SentRequest) -> Answer:
            is_target = request.url == "http://target.test/api/users"
            return limiter(request) if is_target else error_page(request)

        target.handler = handler

        assert scan().status == "safe"

    @pytest.mark.parametrize("per_second", [1, 3, 5, 8, 12])
    def test_steady_refill_is_rarely_taken_for_a_bypass(
        self,
        clock: Clock,
        target: FakeTarget,
        per_second: float,
    ) -> None:
        random.seed(1)
        false_alarms = 0

        for _ in range(50):
            clock.sleep(random.random())
            target.handler = TokenBucket(clock, 5, per_second)
            false_alarms += scan().status == "vulnerable"

        assert false_alarms <= 1

    @pytest.mark.parametrize("seconds", [0.5, 1, 2])
    @pytest.mark.parametrize("limit", [1, 2, 5])
    def test_window_that_ends_meanwhile_is_not_a_bypass(
        self,
        clock: Clock,
        target: FakeTarget,
        limit: int,
        seconds: float,
    ) -> None:
        random.seed(1)

        for _ in range(20):
            clock.sleep(random.random())
            target.handler = FixedWindow(clock, limit, seconds)

            assert scan().status == "safe"

    def test_target_that_hangs_up_after_a_refusal_keeps_its_verdict(
        self,
        clock: Clock,
        target: FakeTarget,
    ) -> None:
        limiter = FixedWindow(clock, 5, 60)

        def handler(request: SentRequest) -> Answer:
            if len(target.sent) > 8:
                raise requests.ConnectionError("Connection reset by peer")
            return limiter(request)

        target.handler = handler
        result = scan()

        assert result.status == "safe"
        assert "2 of 14 bypass techniques" in result.details

    def test_untested_techniques_are_not_claimed(
        self,
        clock: Clock,
        target: FakeTarget,
    ) -> None:
        target.handler = FixedWindow(clock, 49, 3600)

        result = scan()

        assert result.status == "safe"
        assert "0 of 14 bypass techniques" in result.details
