"""
ⒸAngelaMos | 2025
test_limiter.py

Tests for the RateLimiter class

Tests:
  Initialization (default, custom settings, provided storage, a
    second init() that must not reset anything)
  Closing, also from another event loop and with a storage that fails
  check() method (first request, multiple rules, strictest result,
    raise behavior, endpoint/user independence, custom key_func,
    auto-init)
  limit() decorator (basic, enforcement, multiple rules, no rules,
    no request, a WebSocket in its place)
  Storage backends that only follow the protocol
  Fallback, fail-open and fail-closed when storage is unavailable
  Settings access
"""
from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any, get_protocol_members

import pytest
from fastapi import WebSocket

from fastapi_420.config import DefenseSettings, RateLimiterSettings, StorageSettings
from fastapi_420.exceptions import (
    HTTP_420_ENHANCE_YOUR_CALM,
    ConfigurationError,
    EnhanceYourCalm,
    StorageError,
)
from fastapi_420.limiter import RateLimiter
from fastapi_420.storage import MemoryStorage
from fastapi_420.types import Algorithm, RateLimitResult, StorageBackend

from tests.conftest import (
    ALGORITHMS,
    WINDOW_HOUR,
    RequestFactory,
)


pytestmark = pytest.mark.usefixtures("frozen_time")


class BrokenStorage(MemoryStorage):
    """
    Storage that says it is healthy but cannot count
    """
    async def increment(self, **_: Any) -> RateLimitResult:
        """
        Fail to count a request
        """
        raise StorageError(operation = "increment")

    async def check_all(self, *_: Any) -> dict[str, RateLimitResult]:
        """
        Fail to count a request in several budgets
        """
        raise StorageError(operation = "check_all")


class UnclosableStorage(BrokenStorage):
    """
    Storage that cannot even be closed
    """
    async def close(self) -> None:
        """
        Fail to close the storage
        """
        raise OSError("connection lost")


class TestRateLimiterInit:
    """
    Tests for RateLimiter initialization
    """
    @pytest.mark.asyncio
    async def test_init_with_defaults(self) -> None:
        limiter = RateLimiter()
        assert limiter.is_initialized is False
        await limiter.init()
        assert limiter.is_initialized is True
        await limiter.close()

    @pytest.mark.asyncio
    async def test_init_with_custom_settings(self) -> None:
        settings = RateLimiterSettings(
            ALGORITHM = Algorithm.TOKEN_BUCKET,
            DEFAULT_LIMIT = "50/minute",
        )
        limiter = RateLimiter(settings = settings)
        await limiter.init()

        assert limiter.settings.ALGORITHM == Algorithm.TOKEN_BUCKET
        assert limiter.settings.DEFAULT_LIMIT == "50/minute"

        await limiter.close()

    @pytest.mark.asyncio
    async def test_init_with_provided_storage(self) -> None:
        storage = MemoryStorage()
        limiter = RateLimiter(storage = storage)
        await limiter.init()

        assert limiter.is_initialized is True

        await limiter.close()

    @pytest.mark.asyncio
    async def test_second_init_keeps_what_the_fallback_has_counted(self) -> None:
        settings = RateLimiterSettings(LOG_VIOLATIONS = False)
        limiter = RateLimiter(settings, BrokenStorage())

        allowed = []
        for _ in range(3):
            await limiter.init()
            result = await limiter.check(
                RequestFactory.create(),
                "2/minute",
                raise_on_limit = False,
            )
            allowed.append(result.allowed)
        await limiter.close()

        assert allowed == [True, True, False]

    @pytest.mark.asyncio
    async def test_second_init_keeps_an_open_circuit_open(self) -> None:
        settings = RateLimiterSettings(
            LOG_VIOLATIONS = False,
            defense = DefenseSettings(ENABLED = True,
                                      CIRCUIT_THRESHOLD = 2),
        )
        limiter = RateLimiter(settings, MemoryStorage())
        for _ in range(3):
            await limiter.check(
                RequestFactory.create(),
                "100/minute",
                raise_on_limit = False,
            )

        await limiter.init()

        assert limiter._circuit_breaker.is_open is True
        await limiter.close()


class TestRateLimiterClose:
    """
    Tests that a limiter is closed after close(), whatever happens
    """
    @pytest.mark.asyncio
    async def test_close_resets_initialized(self) -> None:
        limiter = RateLimiter()
        await limiter.init()
        assert limiter.is_initialized is True

        await limiter.close()
        assert limiter.is_initialized is False

    @pytest.mark.parametrize("given", [True, False], ids = ["given", "default"])
    def test_limiter_of_a_running_loop_can_be_closed_in_another_one(
        self,
        given: bool,
    ) -> None:
        limiter = RateLimiter(
            RateLimiterSettings(),
            MemoryStorage() if given else None,
        )

        with asyncio.Runner() as first, asyncio.Runner() as second:
            first.run(limiter.check(RequestFactory.create(), "1/minute"))
            second.run(limiter.close())
            closed = not limiter.is_initialized
            result = second.run(limiter.check(RequestFactory.create(), "1/minute"))

        assert closed
        assert result.allowed is True

    @pytest.mark.asyncio
    async def test_storage_that_fails_to_close_does_not_keep_the_limiter_open(
        self,
    ) -> None:
        limiter = RateLimiter(RateLimiterSettings(), UnclosableStorage())
        await limiter.check(RequestFactory.create(), "1/minute")
        fallback = limiter._fallback_storage

        with pytest.raises(OSError, match = "connection lost"):
            await limiter.close()

        assert limiter.is_initialized is False
        assert len(fallback._windows) == 0


class TestRateLimiterCheck:
    """
    Tests for RateLimiter.check() method
    """
    @pytest.mark.asyncio
    async def test_check_allows_first_request(self) -> None:
        storage = MemoryStorage()
        limiter = RateLimiter(storage = storage)
        await limiter.init()

        request = RequestFactory.create()
        result = await limiter.check(request, "100/minute", raise_on_limit = False)

        assert result.allowed is True
        assert result.remaining == 99

        await limiter.close()

    @pytest.mark.asyncio
    async def test_check_multiple_rules(self) -> None:
        storage = MemoryStorage()
        limiter = RateLimiter(storage = storage)
        await limiter.init()

        request = RequestFactory.create()
        result = await limiter.check(
            request,
            "100/minute",
            "1000/hour",
            raise_on_limit = False,
        )

        assert result.allowed is True

        await limiter.close()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "rules",
        [("3/minute",
          "1000/hour"),
         ("1000/hour",
          "3/minute")],
        ids = ["strictest first",
               "strictest last"],
    )
    async def test_check_returns_the_strictest_rule(
        self,
        rules: tuple[str,
                     str],
    ) -> None:
        limiter = RateLimiter(storage = MemoryStorage())

        result = await limiter.check(RequestFactory.create(), *rules)
        await limiter.close()

        assert (result.limit, result.remaining) == (3, 2)

    @pytest.mark.asyncio
    async def test_check_returns_the_longest_wait(self) -> None:
        limiter = RateLimiter(storage = MemoryStorage())

        for _ in range(3):
            result = await limiter.check(
                RequestFactory.create(),
                "2/hour",
                "2/minute",
                raise_on_limit = False,
            )
        await limiter.close()

        assert result.allowed is False
        assert result.retry_after == WINDOW_HOUR

    @pytest.mark.asyncio
    async def test_check_uses_default_rules_when_none_provided(self) -> None:
        settings = RateLimiterSettings(
            DEFAULT_LIMITS = ["50/minute"],
        )
        storage = MemoryStorage()
        limiter = RateLimiter(settings = settings, storage = storage)
        await limiter.init()

        request = RequestFactory.create()
        result = await limiter.check(request, raise_on_limit = False)

        assert result.allowed is True
        assert result.limit == 50

        await limiter.close()

    @pytest.mark.asyncio
    async def test_check_raises_on_limit(self) -> None:
        storage = MemoryStorage()
        limiter = RateLimiter(storage = storage)
        await limiter.init()

        request = RequestFactory.create()

        for _ in range(5):
            await limiter.check(request, "5/minute", raise_on_limit = False)

        with pytest.raises(EnhanceYourCalm) as exc_info:
            await limiter.check(request, "5/minute", raise_on_limit = True)

        assert exc_info.value.status_code == HTTP_420_ENHANCE_YOUR_CALM

        await limiter.close()

    @pytest.mark.asyncio
    async def test_check_returns_result_when_not_raising(self) -> None:
        storage = MemoryStorage()
        limiter = RateLimiter(storage = storage)
        await limiter.init()

        request = RequestFactory.create()

        for _ in range(5):
            await limiter.check(request, "5/minute", raise_on_limit = False)

        result = await limiter.check(request, "5/minute", raise_on_limit = False)

        assert result.allowed is False
        assert result.remaining == 0

        await limiter.close()

    @pytest.mark.asyncio
    async def test_check_different_endpoints_independent(self) -> None:
        storage = MemoryStorage()
        limiter = RateLimiter(storage = storage)
        await limiter.init()

        request1 = RequestFactory.create(path = "/api/endpoint1")
        request2 = RequestFactory.create(path = "/api/endpoint2")

        for _ in range(5):
            await limiter.check(request1, "5/minute", raise_on_limit = False)

        result1 = await limiter.check(request1, "5/minute", raise_on_limit = False)
        result2 = await limiter.check(request2, "5/minute", raise_on_limit = False)

        assert result1.allowed is False
        assert result2.allowed is True

        await limiter.close()

    @pytest.mark.asyncio
    async def test_check_different_users_independent(self) -> None:
        storage = MemoryStorage()
        limiter = RateLimiter(storage = storage)
        await limiter.init()

        request1 = RequestFactory.create(client_ip = "192.168.1.1")
        request2 = RequestFactory.create(client_ip = "192.168.1.2")

        for _ in range(5):
            await limiter.check(request1, "5/minute", raise_on_limit = False)

        result1 = await limiter.check(request1, "5/minute", raise_on_limit = False)
        result2 = await limiter.check(request2, "5/minute", raise_on_limit = False)

        assert result1.allowed is False
        assert result2.allowed is True

        await limiter.close()

    @pytest.mark.asyncio
    async def test_check_with_custom_key_func(self) -> None:
        storage = MemoryStorage()
        limiter = RateLimiter(storage = storage)
        await limiter.init()

        def custom_key(request):
            return "shared_key"

        request1 = RequestFactory.create(client_ip = "192.168.1.1")
        request2 = RequestFactory.create(client_ip = "192.168.1.2")

        for _ in range(5):
            await limiter.check(
                request1,
                "5/minute",
                key_func = custom_key,
                raise_on_limit = False,
            )

        result = await limiter.check(
            request2,
            "5/minute",
            key_func = custom_key,
            raise_on_limit = False,
        )

        assert result.allowed is False

        await limiter.close()

    @pytest.mark.asyncio
    async def test_check_auto_initializes(self) -> None:
        storage = MemoryStorage()
        limiter = RateLimiter(storage = storage)

        assert limiter.is_initialized is False

        request = RequestFactory.create()
        result = await limiter.check(request, "100/minute", raise_on_limit = False)

        assert limiter.is_initialized is True
        assert result.allowed is True

        await limiter.close()


class TestRateLimiterDecorator:
    """
    Tests for RateLimiter.limit() decorator
    """
    @pytest.mark.asyncio
    async def test_decorator_basic_usage(self) -> None:
        storage = MemoryStorage()
        limiter = RateLimiter(storage = storage)
        await limiter.init()

        @limiter.limit("100/minute")
        async def endpoint(request):
            return {"success": True}

        request = RequestFactory.create()
        result = await endpoint(request)

        assert result == {"success": True}

        await limiter.close()

    @pytest.mark.asyncio
    async def test_decorator_enforces_limit(self) -> None:
        storage = MemoryStorage()
        limiter = RateLimiter(storage = storage)
        await limiter.init()

        @limiter.limit("5/minute")
        async def endpoint(request):
            return {"success": True}

        request = RequestFactory.create()

        for _ in range(5):
            await endpoint(request)

        with pytest.raises(EnhanceYourCalm):
            await endpoint(request)

        await limiter.close()

    @pytest.mark.asyncio
    async def test_decorator_multiple_rules(self) -> None:
        storage = MemoryStorage()
        limiter = RateLimiter(storage = storage)
        await limiter.init()

        @limiter.limit("100/minute", "1000/hour")
        async def endpoint(request):
            return {"success": True}

        request = RequestFactory.create()
        result = await endpoint(request)

        assert result == {"success": True}

        await limiter.close()

    @pytest.mark.asyncio
    async def test_decorator_without_rules_applies_the_default_limits(self) -> None:
        settings = RateLimiterSettings(DEFAULT_LIMITS = ["100/hour", "2/minute"])
        limiter = RateLimiter(settings = settings, storage = MemoryStorage())

        @limiter.limit()
        async def endpoint(request):
            return {"success": True}

        for _ in range(2):
            await endpoint(RequestFactory.create())
        with pytest.raises(EnhanceYourCalm) as exc_info:
            await endpoint(RequestFactory.create())
        await limiter.close()

        assert exc_info.value.result.limit == 2

    def test_decorator_without_request_is_an_error(self) -> None:
        limiter = RateLimiter(storage = MemoryStorage())

        with pytest.raises(ConfigurationError, match = "endpoint does not get"):

            @limiter.limit("5/minute")
            async def endpoint():
                return {"success": True}

    def test_decorator_does_not_take_a_websocket_for_a_forgotten_request(self) -> None:
        limiter = RateLimiter(storage = MemoryStorage())

        async def connect(websocket: WebSocket, token = "") -> None:
            await websocket.accept()

        with pytest.raises(ConfigurationError, match = "WebSocket") as exc_info:
            limiter.limit("5/minute")(connect)

        assert "RateLimitDep" not in str(exc_info.value)

    @pytest.mark.asyncio
    async def test_decorator_called_without_request_is_an_error(self) -> None:
        limiter = RateLimiter(storage = MemoryStorage())
        calls = []

        @limiter.limit("5/minute")
        async def endpoint(data):
            calls.append(data)

        with pytest.raises(ConfigurationError, match = "endpoint does not get"):
            await endpoint("not a request")
        await limiter.close()

        assert calls == []

    @pytest.mark.asyncio
    async def test_decorator_needs_no_request_while_disabled(self) -> None:
        limiter = RateLimiter(RateLimiterSettings(ENABLED = False))

        @limiter.limit("5/minute")
        async def endpoint(request):
            return {"success": True}

        assert await endpoint(None) == {"success": True}

    @pytest.mark.asyncio
    async def test_decorator_request_in_kwargs(self) -> None:
        storage = MemoryStorage()
        limiter = RateLimiter(storage = storage)
        await limiter.init()

        @limiter.limit("100/minute")
        async def endpoint(data: str, request = None):
            return {"data": data}

        request = RequestFactory.create()
        result = await endpoint("test", request = request)

        assert result == {"data": "test"}

        await limiter.close()


class TestCustomStorage:
    """
    Tests for a backend that has the methods of the protocol and no more
    """
    @pytest.mark.asyncio
    @pytest.mark.parametrize("algorithm", ALGORITHMS)
    @pytest.mark.parametrize("defended", [False, True])
    async def test_protocol_is_all_a_backend_needs(
        self,
        algorithm: Algorithm,
        defended: bool,
    ) -> None:
        memory = MemoryStorage()
        methods = get_protocol_members(StorageBackend)
        backend = SimpleNamespace(**{name: getattr(memory, name) for name in methods})
        settings = RateLimiterSettings(
            ALGORITHM = algorithm,
            LOG_VIOLATIONS = False,
            defense = DefenseSettings(ENABLED = defended),
        )
        limiter = RateLimiter(settings, backend)

        await limiter.init()
        results = [
            await limiter.check(
                RequestFactory.create(),
                "2/minute",
                "100/hour",
                raise_on_limit = False,
            ) for _ in range(3)
        ]
        await limiter.close()

        assert isinstance(backend, StorageBackend)
        assert [result.allowed for result in results] == [True, True, False]

    def test_backend_that_lacks_a_method_is_rejected_at_creation(self) -> None:
        memory = MemoryStorage()
        lacking = {"check_all", "increment_fixed_window"}
        methods = get_protocol_members(StorageBackend) - lacking
        backend = SimpleNamespace(**{name: getattr(memory, name) for name in methods})

        only_these = "it has no check_all, increment_fixed_window$"
        with pytest.raises(ConfigurationError, match = only_these):
            RateLimiter(storage = backend)


@pytest.mark.parametrize(
    "rules",
    [["2/minute"],
     ["2/minute",
      "100/hour"]],
    ids = ["one rule",
           "two rules"],
)
class TestRateLimiterFailOpen:
    """
    Tests for a storage of any kind that fails to count
    """
    @staticmethod
    async def send_three_requests(
        rules: list[str],
        fallback: bool,
        fail_open: bool,
    ) -> list[RateLimitResult]:
        """
        Send three requests to a limiter whose storage cannot count
        """
        limiter = RateLimiter(
            RateLimiterSettings(
                FAIL_OPEN = fail_open,
                storage = StorageSettings(FALLBACK_TO_MEMORY = fallback),
            ),
            BrokenStorage(),
        )
        try:
            return [
                await limiter.check(
                    RequestFactory.create(),
                    *rules,
                    raise_on_limit = False,
                ) for _ in range(3)
            ]
        finally:
            await limiter.close()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("fail_open", [True, False])
    async def test_fallback_takes_over(
        self,
        rules: list[str],
        fail_open: bool,
    ) -> None:
        results = await self.send_three_requests(rules, True, fail_open)

        assert [result.allowed for result in results] == [True, True, False]

    @pytest.mark.asyncio
    async def test_fail_open_allows_requests_on_storage_failure(
        self,
        rules: list[str],
    ) -> None:
        results = await self.send_three_requests(rules, False, True)

        assert all(result.allowed for result in results)
        assert not any(result.is_enforced for result in results)

    @pytest.mark.asyncio
    async def test_fail_closed_raises_on_storage_failure(
        self,
        rules: list[str],
    ) -> None:
        with pytest.raises(StorageError) as exc_info:
            await self.send_three_requests(rules, False, False)

        assert isinstance(exc_info.value.__cause__, StorageError)


class TestRateLimiterSettings:
    """
    Tests for settings access
    """
    @pytest.mark.asyncio
    async def test_settings_property(self) -> None:
        settings = RateLimiterSettings(
            HTTP_420_MESSAGE = "Custom message",
            HTTP_420_DETAIL = "Custom detail",
        )
        limiter = RateLimiter(settings = settings)

        assert limiter.settings.HTTP_420_MESSAGE == "Custom message"
        assert limiter.settings.HTTP_420_DETAIL == "Custom detail"

    @pytest.mark.asyncio
    async def test_is_initialized_property(self) -> None:
        limiter = RateLimiter()
        assert limiter.is_initialized is False

        await limiter.init()
        assert limiter.is_initialized is True

        await limiter.close()
        assert limiter.is_initialized is False
