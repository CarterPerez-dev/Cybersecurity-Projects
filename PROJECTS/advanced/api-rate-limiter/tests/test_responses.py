"""
ⒸAngelaMos | 2026
test_responses.py

Tests for what a client gets to see of a limit

A client only knows what the response tells it, so every test reads
the status, the headers or the body of real HTTP responses.

Tests:
  Rejections - every integration sends the same body and headers
  INCLUDE_HEADERS - switches off every header but Retry-After
  Retry-After - a client that waits that long gets through
  Several limits - the headers describe the one that rejects
  Outage - a limit that is not enforced is not advertised
  Heavy load - a client that is rejected because of all others is told
    when to come back, and no limit
"""
from __future__ import annotations

from typing import Any

import pytest
import time_machine
from fakeredis import FakeServer
from fastapi import Depends, FastAPI, Request
from httpx import Response

from fastapi_420.config import (
    DefenseSettings,
    RateLimiterSettings,
    StorageSettings,
)
from fastapi_420.dependencies import RateLimitDep
from fastapi_420.exceptions import HTTP_420_ENHANCE_YOUR_CALM, StorageBusyError
from fastapi_420.limiter import RateLimiter
from fastapi_420.middleware import RateLimitMiddleware, SlowDownMiddleware
from fastapi_420.storage import MemoryStorage
from fastapi_420.types import Algorithm, RateLimitResult, StorageType

from tests.conftest import (
    FAKE_REDIS_URL,
    FROZEN_TIME,
    get_responses,
)


pytestmark = pytest.mark.usefixtures("frozen_time")

INTEGRATIONS = ["middleware", "decorator", "dependency"]


class BusyStorage(MemoryStorage):
    """
    Storage that works, but has no connection left
    """
    async def increment(self, **_: Any) -> RateLimitResult:
        """
        Give up after waiting for a connection
        """
        raise StorageBusyError(
            operation = "increment",
            backend = StorageType.REDIS,
            connections = 7,
            waited = 2.5,
        )


def create_limiter(**settings: Any) -> RateLimiter:
    """
    Create a limiter with its own memory storage
    """
    return RateLimiter(
        RateLimiterSettings(LOG_VIOLATIONS = False,
                            **settings),
        MemoryStorage(),
    )


async def get_items(request: Request) -> list[str]:
    """
    Endpoint that every app in this file serves at /items
    """
    return []


def create_app(
    limiter: RateLimiter,
    integration: str,
    rule: str = "2/minute",
) -> FastAPI:
    """
    Create an app that limits /items in one of three ways
    """
    app = FastAPI()

    if integration == "middleware":
        app.add_middleware(RateLimitMiddleware, limiter = limiter, default_limit = rule)
        app.add_api_route("/items", get_items)
    elif integration == "decorator":
        app.add_api_route("/items", limiter.limit(rule)(get_items))
    else:
        limit = Depends(RateLimitDep(rule, limiter = limiter))
        app.add_api_route("/items", get_items, dependencies = [limit])

    return app


def limit_headers(response: Response) -> set[str]:
    """
    List the headers of a response that describe a limit
    """
    return {
        name
        for name in response.headers
        if name.startswith(("ratelimit-", "retry-"))
    }


class TestRejection:
    """
    Tests that a 420 looks the same whichever way the route is limited
    """
    @pytest.mark.asyncio
    @pytest.mark.parametrize("integration", INTEGRATIONS)
    async def test_body_is_the_same_for_every_integration(
        self,
        integration: str,
    ) -> None:
        app = create_app(create_limiter(), integration)

        *_, rejected = await get_responses(app, ["/items"] * 3)

        assert rejected.status_code == HTTP_420_ENHANCE_YOUR_CALM
        assert rejected.json() == {
            "detail": {
                "message": "Enhance your calm",
                "detail": "Rate limit exceeded. Take a breather.",
                "limit_info": {
                    "RateLimit-Limit": "2",
                    "RateLimit-Remaining": "0",
                    "RateLimit-Reset": "60",
                    "Retry-After": "60",
                },
            }
        }

    @pytest.mark.asyncio
    @pytest.mark.parametrize("integration", INTEGRATIONS)
    async def test_headers_repeat_the_limit_from_the_body(
        self,
        integration: str,
    ) -> None:
        app = create_app(create_limiter(), integration)

        *_, rejected = await get_responses(app, ["/items"] * 3)

        limit_info = rejected.json()["detail"]["limit_info"]
        assert {name: rejected.headers[name] for name in limit_info} == limit_info

    @pytest.mark.asyncio
    @pytest.mark.parametrize("integration", INTEGRATIONS)
    async def test_text_comes_from_the_settings(self, integration: str) -> None:
        limiter = create_limiter(
            HTTP_420_MESSAGE = "Slow down",
            HTTP_420_DETAIL = "Come back later",
        )
        app = create_app(limiter, integration)

        *_, rejected = await get_responses(app, ["/items"] * 3)

        body = rejected.json()["detail"]
        assert (body["message"], body["detail"]) == ("Slow down", "Come back later")

    @pytest.mark.asyncio
    @pytest.mark.parametrize("integration", INTEGRATIONS)
    async def test_without_headers_only_retry_after_is_left(
        self,
        integration: str,
    ) -> None:
        app = create_app(create_limiter(INCLUDE_HEADERS = False), integration)

        allowed, _, rejected = await get_responses(app, ["/items"] * 3)

        assert limit_headers(allowed) == set()
        assert limit_headers(rejected) == {"retry-after"}


class TestRetryAfter:
    """
    Tests that a client which does what it is told gets through
    """
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("algorithm",
         "rule",
         "advertised"),
        [
            (Algorithm.SLIDING_WINDOW,
             "5/minute",
             50),
            (Algorithm.FIXED_WINDOW,
             "5/minute",
             50),
            (Algorithm.TOKEN_BUCKET,
             "100/minute",
             1),
        ],
    )
    async def test_client_that_waits_is_served(
        self,
        frozen_time: time_machine.Traveller,
        algorithm: Algorithm,
        rule: str,
        advertised: int,
    ) -> None:
        app = create_app(create_limiter(ALGORITHM = algorithm), "middleware", rule)
        requests = int(rule.partition("/")[0]) + 1

        frozen_time.move_to(FROZEN_TIME + 10.4)
        *_, rejected = await get_responses(app, ["/items"] * requests)
        frozen_time.shift(int(rejected.headers["Retry-After"]))
        [retried] = await get_responses(app, ["/items"])

        assert rejected.status_code == HTTP_420_ENHANCE_YOUR_CALM
        assert rejected.headers["Retry-After"] == str(advertised)
        assert retried.status_code == 200


class TestSeveralLimits:
    """
    Tests for a route that more than one limit applies to
    """
    @staticmethod
    def create_slowed_down_app(added_last: type) -> FastAPI:
        """
        Create an app that slows down per minute and rejects per hour

        The middleware that is added last sees the response last
        """
        limiter = create_limiter()
        app = FastAPI()
        app.add_api_route("/items", get_items)

        limits = {
            RateLimitMiddleware: {
                "default_limit": "4/hour"
            },
            SlowDownMiddleware: {
                "threshold_limit": "2/minute"
            },
        }
        for middleware in sorted(limits, key = lambda added: added is added_last):
            app.add_middleware(middleware, limiter = limiter, **limits[middleware])
        return app

    @pytest.mark.asyncio
    @pytest.mark.parametrize("integration", ["decorator", "dependency"])
    async def test_headers_describe_the_limit_that_rejects(
        self,
        integration: str,
    ) -> None:
        limiter = create_limiter()
        app = create_app(limiter, integration)
        app.add_middleware(
            RateLimitMiddleware,
            limiter = limiter,
            default_limit = "100/hour",
        )

        allowed, _, rejected = await get_responses(app, ["/items"] * 3)

        limit_info = rejected.json()["detail"]["limit_info"]
        assert allowed.headers["RateLimit-Limit"] == "100"
        assert {name: rejected.headers[name] for name in limit_info} == limit_info

    @pytest.mark.asyncio
    @pytest.mark.usefixtures("delays")
    @pytest.mark.parametrize("added_last", [RateLimitMiddleware, SlowDownMiddleware])
    async def test_rejection_keeps_its_own_waiting_time(self, added_last: type) -> None:
        app = self.create_slowed_down_app(added_last)

        *_, rejected = await get_responses(app, ["/items"] * 5)

        assert rejected.status_code == HTTP_420_ENHANCE_YOUR_CALM
        assert rejected.headers["Retry-After"] == "3600"
        assert rejected.headers["RateLimit-Limit"] == "4"

    @pytest.mark.asyncio
    @pytest.mark.usefixtures("delays")
    @pytest.mark.parametrize("added_last", [RateLimitMiddleware, SlowDownMiddleware])
    async def test_served_request_is_not_told_to_retry(self, added_last: type) -> None:
        app = self.create_slowed_down_app(added_last)

        *_, slowed_down = await get_responses(app, ["/items"] * 3)

        assert slowed_down.status_code == 200
        assert "Retry-After" not in slowed_down.headers
        assert slowed_down.headers["RateLimit-Limit"] == "4"


class TestOutage:
    """
    Tests for responses while no limit can be enforced
    """
    @pytest.mark.asyncio
    async def test_open_limiter_neither_advertises_a_limit_nor_delays(
        self,
        redis_server: FakeServer,
        delays: list[float],
    ) -> None:
        limiter = RateLimiter(
            RateLimiterSettings(
                storage = StorageSettings(
                    REDIS_URL = FAKE_REDIS_URL,
                    FALLBACK_TO_MEMORY = False,
                )
            )
        )
        app = create_app(limiter, "middleware")
        app.add_middleware(SlowDownMiddleware, limiter = limiter)

        await limiter.init()
        redis_server.connected = False
        responses = await get_responses(app, ["/items"] * 5)
        await limiter.close()

        assert [response.status_code for response in responses] == [200] * 5
        assert [limit_headers(response) for response in responses] == [set()] * 5
        assert delays == []


class TestHeavyLoad:
    """
    Tests for a client that is rejected without being over its own limit
    """
    @staticmethod
    def create_busy_limiter() -> RateLimiter:
        """
        Create a limiter whose storage has no connection left
        """
        return RateLimiter(RateLimiterSettings(LOG_VIOLATIONS = False), BusyStorage())

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("defense",
         "wait"),
        [
            (None,
             "3"),
            (
                DefenseSettings(
                    ENABLED = True,
                    CIRCUIT_THRESHOLD = 1,
                    CIRCUIT_WINDOW = 3,
                    CIRCUIT_RECOVERY_TIME = 3,
                ),
                "3",
            ),
            (
                DefenseSettings(
                    ENABLED = True,
                    ENDPOINT_LIMITS = {"GET:/items": ["1/minute"]},
                ),
                "60",
            ),
        ],
        ids = ["busy storage",
               "open circuit",
               "busy endpoint"],
    )
    @pytest.mark.parametrize("integration", INTEGRATIONS)
    async def test_client_only_learns_when_to_come_back(
        self,
        integration: str,
        defense: DefenseSettings | None,
        wait: str,
    ) -> None:
        limiter = self.create_busy_limiter()
        if defense:
            limiter = create_limiter(defense = defense)
        app = create_app(limiter, integration)

        await get_responses(app, ["/items"], client_ip = "198.51.100.1")
        [rejected] = await get_responses(app, ["/items"])

        assert rejected.status_code == HTTP_420_ENHANCE_YOUR_CALM
        assert limit_headers(rejected) == {"retry-after"}
        assert rejected.headers["Retry-After"] == wait
        assert rejected.json()["detail"] == {
            "message": "Enhance your calm",
            "detail": "API is under heavy load. Please try again later.",
            "limit_info": {
                "Retry-After": wait
            },
        }

    @pytest.mark.asyncio
    async def test_slow_down_makes_it_wait_and_does_not_make_up_a_limit(
        self,
        delays: list[float],
    ) -> None:
        app = FastAPI()
        app.add_api_route("/items", get_items)
        app.add_middleware(SlowDownMiddleware, limiter = self.create_busy_limiter())

        [response] = await get_responses(app, ["/items"])

        assert response.status_code == 200
        assert limit_headers(response) == set()
        assert delays == [5]
