"""
ⒸAngelaMos | 2025
test_integration.py

End-to-end integration tests across all integration patterns

Tests:
  RateLimitMiddleware - path exclusion, limit enforcement, headers,
    and WebSocket connections, which it does not limit
  @limiter.limit() decorator - basic flow and rejection
  Decorated functions - async, plain def, wrapped and streaming ones,
    and which parameters count as the request
  RateLimitDep dependency injection - per-route limits
  ScopedRateLimiter - default rules and rules for a single endpoint
  SlowDownMiddleware - progressive delay behavior
  Concurrent requests and multi-client IP independence
  Algorithm-specific integration (sliding, token, fixed)
"""
from __future__ import annotations

import asyncio
import functools
import threading
from collections.abc import AsyncIterator, Iterator
from typing import TYPE_CHECKING, Annotated, Any

import pytest
from fastapi import Depends, FastAPI, Request, WebSocket
from fastapi.requests import HTTPConnection
from httpx import ASGITransport, AsyncClient
from pydantic import BaseModel
from starlette.testclient import TestClient

from fastapi_420.config import FingerprintSettings, RateLimiterSettings
from fastapi_420.dependencies import (
    RateLimitDep,
    ScopedRateLimiter,
    create_rate_limit_dep,
    set_global_limiter,
)
from fastapi_420.exceptions import (
    HTTP_420_ENHANCE_YOUR_CALM,
    ConfigurationError,
    EnhanceYourCalm,
)
from fastapi_420.limiter import RateLimiter
from fastapi_420.middleware import RateLimitMiddleware, SlowDownMiddleware
from fastapi_420.storage import MemoryStorage
from fastapi_420.types import Algorithm

from tests.conftest import (
    RequestFactory,
    assert_420_response,
    assert_rate_limit_headers,
    get_statuses,
)

if TYPE_CHECKING:
    from starlette.requests import Request as UnresolvedRequest


pytestmark = pytest.mark.usefixtures("frozen_time")


def create_app_with_middleware(
    limiter: RateLimiter,
    default_limit: str = "100/minute",
    exclude_paths: list[str] | None = None,
) -> FastAPI:
    """
    Create a FastAPI app with rate limiting middleware
    """
    app = FastAPI(title = "Test App")

    @app.get("/")
    async def root():
        return {"message": "Hello World"}

    @app.get("/health")
    async def health():
        return {"status": "healthy"}

    @app.get("/api/test")
    async def test_endpoint():
        return {"endpoint": "test"}

    @app.post("/api/test")
    async def test_endpoint_post():
        return {"created": True}

    @app.get("/api/protected")
    async def protected():
        return {"protected": True}

    app.add_middleware(
        RateLimitMiddleware,
        limiter = limiter,
        default_limit = default_limit,
        exclude_paths = exclude_paths,
    )

    return app


def create_app_with_decorator(limiter: RateLimiter) -> FastAPI:
    """
    Create a FastAPI app using decorators for rate limiting
    """
    app = FastAPI(title = "Test App")

    @app.get("/")
    async def root():
        return {"message": "Hello World"}

    @app.get("/api/limited")
    @limiter.limit("5/minute")
    async def limited_endpoint(request: Request):
        return {"limited": True}

    @app.get("/api/multi-limited")
    @limiter.limit("10/minute", "100/hour")
    async def multi_limited_endpoint(request: Request):
        return {"multi": True}

    @app.get("/api/unlimited")
    async def unlimited_endpoint():
        return {"unlimited": True}

    return app


def create_app_with_dependency(limiter: RateLimiter) -> FastAPI:
    """
    Create a FastAPI app using dependency injection for rate limiting
    """
    app = FastAPI(title = "Test App")
    set_global_limiter(limiter)

    rate_limit = create_rate_limit_dep("5/minute")

    @app.get("/")
    async def root():
        return {"message": "Hello World"}

    @app.get("/api/limited", dependencies = [Depends(rate_limit)])
    async def limited_endpoint():
        return {"limited": True}

    @app.get("/api/with-result")
    async def with_result_endpoint(result = Depends(RateLimitDep("10/minute"))):
        return {"remaining": result.remaining}

    return app


class LoginForm(BaseModel):
    """
    Request body
    """
    username: str


async def read_other_name(r: Request) -> str:
    """
    Endpoint that does not call the request by its usual name
    """
    return r.method


async def read_connection(connection: HTTPConnection) -> str:
    """
    Endpoint that takes the request as its base class
    """
    return connection.url.path


def read_annotated(client: Annotated[Request, "whoever is asking"]) -> str:
    """
    Endpoint that says more about the request than its type
    """
    return client.method


async def read_unresolved(request: UnresolvedRequest) -> str:
    """
    Endpoint whose type only exists for the type checker
    """
    return request.method


async def read_nothing() -> None:
    """
    Endpoint without parameters
    """


async def read_query(q: str | None = None, tags: list[str] | None = None) -> None:
    """
    Endpoint that only reads the query string
    """


async def read_body(request: LoginForm) -> None:
    """
    Endpoint that calls the body "request"
    """


async def read_websocket(websocket: WebSocket) -> None:
    """
    Endpoint of a connection that is not an HTTP request
    """


class TestMiddlewareIntegration:
    """
    Integration tests for RateLimitMiddleware
    """
    @pytest.mark.asyncio
    async def test_middleware_allows_requests_under_limit(self) -> None:
        storage = MemoryStorage()
        settings = RateLimiterSettings(INCLUDE_HEADERS = True)
        limiter = RateLimiter(settings = settings, storage = storage)
        await limiter.init()

        app = create_app_with_middleware(limiter, "100/minute")

        async with AsyncClient(transport = ASGITransport(app = app),
                               base_url = "http://test") as client:
            response = await client.get("/api/test")

            assert response.status_code == 200
            assert response.json() == {"endpoint": "test"}
            assert_rate_limit_headers(dict(response.headers), expected_limit = 100)

        await limiter.close()

    @pytest.mark.asyncio
    async def test_middleware_returns_420_when_exceeded(self) -> None:
        storage = MemoryStorage()
        limiter = RateLimiter(storage = storage)
        await limiter.init()

        app = create_app_with_middleware(limiter, "5/minute")

        async with AsyncClient(transport = ASGITransport(app = app),
                               base_url = "http://test") as client:
            for _ in range(5):
                response = await client.get("/api/test")
                assert response.status_code == 200

            response = await client.get("/api/test")
            assert_420_response(response)

        await limiter.close()

    @pytest.mark.asyncio
    async def test_middleware_excludes_health_endpoint(self) -> None:
        storage = MemoryStorage()
        limiter = RateLimiter(storage = storage)
        await limiter.init()

        app = create_app_with_middleware(limiter, "1/minute")

        async with AsyncClient(transport = ASGITransport(app = app),
                               base_url = "http://test") as client:
            for _ in range(10):
                response = await client.get("/health")
                assert response.status_code == 200

        await limiter.close()

    @pytest.mark.asyncio
    async def test_middleware_excludes_custom_paths(self) -> None:
        storage = MemoryStorage()
        limiter = RateLimiter(storage = storage)
        await limiter.init()

        app = create_app_with_middleware(
            limiter,
            "1/minute",
            exclude_paths = ["/api/test"],
        )

        async with AsyncClient(transport = ASGITransport(app = app),
                               base_url = "http://test") as client:
            for _ in range(10):
                response = await client.get("/api/test")
                assert response.status_code == 200

        await limiter.close()

    @pytest.mark.asyncio
    async def test_middleware_different_endpoints_independent(self) -> None:
        storage = MemoryStorage()
        limiter = RateLimiter(storage = storage)
        await limiter.init()

        app = create_app_with_middleware(limiter, "3/minute")

        async with AsyncClient(transport = ASGITransport(app = app),
                               base_url = "http://test") as client:
            for _ in range(3):
                await client.get("/api/test")

            response1 = await client.get("/api/test")
            response2 = await client.get("/api/protected")

            assert response1.status_code == HTTP_420_ENHANCE_YOUR_CALM
            assert response2.status_code == 200

        await limiter.close()

    @pytest.mark.asyncio
    async def test_middleware_post_and_get_independent_limits(self) -> None:
        storage = MemoryStorage()
        limiter = RateLimiter(storage = storage)
        await limiter.init()

        app = create_app_with_middleware(limiter, "3/minute")

        async with AsyncClient(transport = ASGITransport(app = app),
                               base_url = "http://test") as client:
            for _ in range(3):
                await client.get("/api/test")

            get_response = await client.get("/api/test")
            assert get_response.status_code == HTTP_420_ENHANCE_YOUR_CALM

            post_response = await client.post("/api/test")
            assert post_response.status_code == 200

        await limiter.close()

    def test_websocket_connections_are_not_limited(self) -> None:
        limiter = RateLimiter(storage = MemoryStorage())
        app = create_app_with_middleware(limiter, "1/minute")

        @app.websocket("/ws")
        async def greet(websocket: WebSocket) -> None:
            await websocket.accept()
            await websocket.send_text("hello")

        greetings = []
        for _ in range(3):
            with TestClient(app).websocket_connect("/ws") as connection:
                greetings.append(connection.receive_text())

        assert greetings == ["hello"] * 3


class TestDecoratorIntegration:
    """
    Integration tests for @limiter.limit() decorator
    """
    @pytest.mark.asyncio
    async def test_decorator_allows_requests_under_limit(self) -> None:
        storage = MemoryStorage()
        limiter = RateLimiter(storage = storage)
        await limiter.init()

        app = create_app_with_decorator(limiter)

        async with AsyncClient(transport = ASGITransport(app = app),
                               base_url = "http://test") as client:
            response = await client.get("/api/limited")
            assert response.status_code == 200
            assert response.json() == {"limited": True}

        await limiter.close()

    @pytest.mark.asyncio
    async def test_decorator_returns_420_when_exceeded(self) -> None:
        storage = MemoryStorage()
        limiter = RateLimiter(storage = storage)
        await limiter.init()

        app = create_app_with_decorator(limiter)

        async with AsyncClient(transport = ASGITransport(app = app),
                               base_url = "http://test") as client:
            for _ in range(5):
                response = await client.get("/api/limited")
                assert response.status_code == 200

            response = await client.get("/api/limited")
            assert_420_response(response)

        await limiter.close()

    @pytest.mark.asyncio
    async def test_decorator_unlimited_endpoint_not_affected(self) -> None:
        storage = MemoryStorage()
        limiter = RateLimiter(storage = storage)
        await limiter.init()

        app = create_app_with_decorator(limiter)

        async with AsyncClient(transport = ASGITransport(app = app),
                               base_url = "http://test") as client:
            for _ in range(100):
                response = await client.get("/api/unlimited")
                assert response.status_code == 200

        await limiter.close()

    @pytest.mark.asyncio
    async def test_decorator_different_endpoints_independent(self) -> None:
        storage = MemoryStorage()
        limiter = RateLimiter(storage = storage)
        await limiter.init()

        app = create_app_with_decorator(limiter)

        async with AsyncClient(transport = ASGITransport(app = app),
                               base_url = "http://test") as client:
            for _ in range(5):
                await client.get("/api/limited")

            response1 = await client.get("/api/limited")
            response2 = await client.get("/api/multi-limited")

            assert response1.status_code == HTTP_420_ENHANCE_YOUR_CALM
            assert response2.status_code == 200

        await limiter.close()


class TestDecoratedFunctions:
    """
    Integration tests for the kinds of functions the decorator accepts
    """
    @pytest.mark.asyncio
    async def test_plain_def_is_limited_and_runs_in_a_worker_thread(self) -> None:
        limiter = RateLimiter(storage = MemoryStorage())
        app = FastAPI()
        threads: list[int] = []

        @app.get("/reports/{report_id}")
        @limiter.limit("3/minute")
        def get_report(request: Request, report_id: int) -> dict[str, int]:
            threads.append(threading.get_ident())
            return {"id": report_id}

        async with AsyncClient(transport = ASGITransport(app = app),
                               base_url = "http://test") as client:
            responses = [await client.get("/reports/7") for _ in range(5)]
        await limiter.close()

        statuses = [response.status_code for response in responses]
        assert statuses == [200] * 3 + [HTTP_420_ENHANCE_YOUR_CALM] * 2
        assert responses[0].json() == {"id": 7}
        assert len(threads) == 3
        assert threading.get_ident() not in threads

    @pytest.mark.asyncio
    @pytest.mark.parametrize("keeps_metadata", [True, False])
    async def test_async_endpoint_below_a_plain_wrapper_is_awaited(
        self,
        keeps_metadata: bool,
    ) -> None:
        limiter = RateLimiter(storage = MemoryStorage())

        async def endpoint(request: Request) -> str:
            return request.method

        def wrapper(request: Request) -> Any:
            return endpoint(request)

        if keeps_metadata:
            functools.update_wrapper(wrapper, endpoint)
        limited = limiter.limit("3/minute")(wrapper)

        assert await limited(RequestFactory.create()) == "GET"
        await limiter.close()

    @pytest.mark.asyncio
    async def test_plain_wrapper_of_an_async_endpoint_can_start_a_task(self) -> None:
        limiter = RateLimiter(storage = MemoryStorage())

        async def endpoint(request: Request) -> str:
            return request.method

        @limiter.limit("3/minute")
        @functools.wraps(endpoint)
        def wrapper(request: Request) -> asyncio.Task[str]:
            return asyncio.create_task(endpoint(request))

        assert await wrapper(RequestFactory.create()) == "GET"
        await limiter.close()

    @pytest.mark.asyncio
    async def test_two_limits_on_a_plain_def(self) -> None:
        limiter = RateLimiter(storage = MemoryStorage())

        @limiter.limit("100/hour")
        @limiter.limit("3/minute")
        def endpoint(request: Request) -> str:
            return request.method

        for _ in range(3):
            assert await endpoint(RequestFactory.create()) == "GET"
        with pytest.raises(EnhanceYourCalm):
            await endpoint(RequestFactory.create())
        await limiter.close()

    @pytest.mark.parametrize("is_async", [True, False])
    def test_endpoint_that_yields_is_rejected_at_definition(
        self,
        is_async: bool,
    ) -> None:
        limiter = RateLimiter(storage = MemoryStorage())

        def stream(request: Request) -> Iterator[int]:
            yield 1

        async def async_stream(request: Request) -> AsyncIterator[int]:
            yield 1

        with pytest.raises(ConfigurationError, match = "RateLimitDep"):
            limiter.limit("3/minute")(async_stream if is_async else stream)

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "endpoint",
        [read_other_name,
         read_connection,
         read_annotated],
    )
    async def test_request_is_found_under_any_name(self, endpoint: Any) -> None:
        limiter = RateLimiter(storage = MemoryStorage())
        app = FastAPI()
        app.get("/items")(limiter.limit("2/minute")(endpoint))

        statuses = await get_statuses(app, ["/items"] * 4)
        await limiter.close()

        assert statuses == [200] * 2 + [HTTP_420_ENHANCE_YOUR_CALM] * 2

    @pytest.mark.parametrize(
        "endpoint",
        [read_nothing,
         read_query,
         read_body,
         read_websocket],
    )
    def test_endpoint_without_the_request_is_rejected_at_definition(
        self,
        endpoint: Any,
    ) -> None:
        limiter = RateLimiter(storage = MemoryStorage())

        with pytest.raises(ConfigurationError, match = endpoint.__name__):
            limiter.limit("3/minute")(endpoint)

    @pytest.mark.asyncio
    async def test_request_can_be_optional(self) -> None:
        limiter = RateLimiter(storage = MemoryStorage())

        @limiter.limit("3/minute")
        async def endpoint(request: Request | None = None) -> str:
            return request.method if request else ""

        assert await endpoint(RequestFactory.create()) == "GET"
        await limiter.close()

    @pytest.mark.asyncio
    async def test_type_that_cannot_be_resolved_is_left_to_the_call(self) -> None:
        limiter = RateLimiter(storage = MemoryStorage())
        endpoint = limiter.limit("3/minute")(read_unresolved)

        assert await endpoint(RequestFactory.create()) == "GET"
        with pytest.raises(ConfigurationError, match = "read_unresolved"):
            await endpoint("not a request")
        await limiter.close()


class TestDependencyIntegration:
    """
    Integration tests for dependency injection
    """
    @pytest.mark.asyncio
    async def test_dependency_allows_requests_under_limit(self) -> None:
        storage = MemoryStorage()
        limiter = RateLimiter(storage = storage)
        await limiter.init()

        app = create_app_with_dependency(limiter)

        async with AsyncClient(transport = ASGITransport(app = app),
                               base_url = "http://test") as client:
            response = await client.get("/api/limited")
            assert response.status_code == 200
            assert response.json() == {"limited": True}

        await limiter.close()

    @pytest.mark.asyncio
    async def test_dependency_returns_420_when_exceeded(self) -> None:
        storage = MemoryStorage()
        limiter = RateLimiter(storage = storage)
        await limiter.init()

        app = create_app_with_dependency(limiter)

        async with AsyncClient(transport = ASGITransport(app = app),
                               base_url = "http://test") as client:
            for _ in range(5):
                response = await client.get("/api/limited")
                assert response.status_code == 200

            response = await client.get("/api/limited")
            assert_420_response(response)

        await limiter.close()

    @pytest.mark.asyncio
    async def test_dependency_with_result_access(self) -> None:
        storage = MemoryStorage()
        limiter = RateLimiter(storage = storage)
        await limiter.init()

        app = create_app_with_dependency(limiter)

        async with AsyncClient(transport = ASGITransport(app = app),
                               base_url = "http://test") as client:
            response = await client.get("/api/with-result")
            assert response.status_code == 200
            data = response.json()
            assert "remaining" in data
            assert data["remaining"] == 9

        await limiter.close()


class TestScopedRateLimiterIntegration:
    """
    Integration tests for ScopedRateLimiter
    """
    @pytest.mark.asyncio
    async def test_scoped_limiter_applies_default_rules(self) -> None:
        storage = MemoryStorage()
        limiter = RateLimiter(storage = storage)
        await limiter.init()
        set_global_limiter(limiter)

        app = FastAPI()
        scoped = ScopedRateLimiter(
            prefix = "/api",
            default_rules = ["5/minute"],
        )

        @app.get("/api/endpoint", dependencies = [Depends(scoped)])
        async def endpoint():
            return {"ok": True}

        async with AsyncClient(transport = ASGITransport(app = app),
                               base_url = "http://test") as client:
            for _ in range(5):
                response = await client.get("/api/endpoint")
                assert response.status_code == 200

            response = await client.get("/api/endpoint")
            assert_420_response(response)

        await limiter.close()

    @pytest.mark.asyncio
    async def test_scoped_limiter_endpoint_specific_rules(self) -> None:
        storage = MemoryStorage()
        limiter = RateLimiter(storage = storage)
        await limiter.init()
        set_global_limiter(limiter)

        app = FastAPI()
        scoped = ScopedRateLimiter(
            prefix = "/api",
            default_rules = ["100/minute"],
            endpoint_rules = {
                "GET:/api/strict": ["2/minute"],
            },
        )

        @app.get("/api/normal", dependencies = [Depends(scoped)])
        async def normal():
            return {"type": "normal"}

        @app.get("/api/strict", dependencies = [Depends(scoped)])
        async def strict():
            return {"type": "strict"}

        async with AsyncClient(transport = ASGITransport(app = app),
                               base_url = "http://test") as client:
            for _ in range(2):
                response = await client.get("/api/strict")
                assert response.status_code == 200

            response = await client.get("/api/strict")
            assert_420_response(response)

            response = await client.get("/api/normal")
            assert response.status_code == 200

        await limiter.close()


class TestSlowDownMiddlewareIntegration:
    """
    Integration tests for SlowDownMiddleware
    """
    @pytest.mark.asyncio
    async def test_slowdown_middleware_allows_requests(self) -> None:
        storage = MemoryStorage()
        settings = RateLimiterSettings(INCLUDE_HEADERS = True)
        limiter = RateLimiter(settings = settings, storage = storage)
        await limiter.init()

        app = FastAPI()

        @app.get("/api/test")
        async def test_endpoint():
            return {"ok": True}

        app.add_middleware(
            SlowDownMiddleware,
            limiter = limiter,
            threshold_limit = "100/minute",
            max_delay_seconds = 1.0,
        )

        async with AsyncClient(transport = ASGITransport(app = app),
                               base_url = "http://test") as client:
            response = await client.get("/api/test")
            assert response.status_code == 200
            assert response.json() == {"ok": True}

        await limiter.close()

    @staticmethod
    async def measure_delays(
        delays: list[float],
        path: str,
        requests: int,
        copies: int = 1,
        **options: Any,
    ) -> list[float]:
        """
        Send requests one after the other and list how long each waits
        """
        app = FastAPI()

        @app.get(path)
        async def test_endpoint() -> dict[str, bool]:
            return {"ok": True}

        limiter = RateLimiter(storage = MemoryStorage())
        for _ in range(copies):
            app.add_middleware(SlowDownMiddleware, limiter = limiter, **options)

        measured = []
        for _ in range(requests):
            delays.clear()
            assert await get_statuses(app, [path]) == [200]
            measured.append(sum(delays))
        return measured

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("options",
         "expected"),
        [
            ({},
             [0] * 40 + [step / 2 for step in range(1, 11)] + [5] * 3),
            (
                {
                    "threshold_limit": "5/minute",
                    "max_delay_seconds": 2
                },
                [0,
                 0.5,
                 1,
                 1.5,
                 2,
                 2,
                 2],
            ),
            ({
                "threshold_limit": "5/minute"
            },
             [0,
              1.25,
              2.5,
              3.75,
              5,
              5,
              5]),
        ],
        ids = ["default",
               "low maximum",
               "low threshold"],
    )
    async def test_delay_grows_until_the_threshold(
        self,
        delays: list[float],
        options: dict[str,
                      Any],
        expected: list[float],
    ) -> None:
        measured = await self.measure_delays(
            delays,
            "/api/test",
            len(expected),
            **options,
        )

        assert measured == pytest.approx(expected)

    @pytest.mark.asyncio
    async def test_two_equal_middlewares_count_a_request_once(
        self,
        delays: list[float],
    ) -> None:
        measured = await self.measure_delays(
            delays,
            "/api/test",
            5,
            copies = 2,
            threshold_limit = "5/minute",
            max_delay_seconds = 2,
        )

        assert measured == [0, 1, 2, 3, 4]

    @pytest.mark.asyncio
    async def test_health_checks_are_not_delayed(self, delays: list[float]) -> None:
        measured = await self.measure_delays(
            delays,
            "/health",
            5,
            threshold_limit = "2/minute",
        )

        assert measured == [0] * 5


class TestConcurrentRequests:
    """
    Integration tests for concurrent request handling
    """
    @pytest.mark.asyncio
    async def test_concurrent_requests_all_counted(self) -> None:
        storage = MemoryStorage()
        limiter = RateLimiter(storage = storage)
        await limiter.init()

        app = create_app_with_middleware(limiter, "100/minute")

        async with AsyncClient(transport = ASGITransport(app = app),
                               base_url = "http://test") as client:
            tasks = [client.get("/api/test") for _ in range(50)]
            responses = await asyncio.gather(*tasks)

            success_count = sum(1 for r in responses if r.status_code == 200)
            assert success_count == 50

        await limiter.close()

    @pytest.mark.asyncio
    async def test_concurrent_requests_enforce_limit(self) -> None:
        storage = MemoryStorage()
        limiter = RateLimiter(storage = storage)
        await limiter.init()

        app = create_app_with_middleware(limiter, "10/minute")

        async with AsyncClient(transport = ASGITransport(app = app),
                               base_url = "http://test") as client:
            tasks = [client.get("/api/test") for _ in range(20)]
            responses = await asyncio.gather(*tasks)

            success_count = sum(1 for r in responses if r.status_code == 200)
            blocked_count = sum(
                1 for r in responses if r.status_code == HTTP_420_ENHANCE_YOUR_CALM
            )

            assert success_count == 10
            assert blocked_count == 10

        await limiter.close()


class TestMultipleClients:
    """
    Integration tests for multiple clients (different IPs)
    """
    @pytest.mark.asyncio
    async def test_different_ips_independent_limits(self) -> None:
        storage = MemoryStorage()
        fingerprint_settings = FingerprintSettings(TRUST_X_FORWARDED_FOR = True)
        settings = RateLimiterSettings(fingerprint = fingerprint_settings)
        limiter = RateLimiter(settings = settings, storage = storage)
        await limiter.init()

        app = create_app_with_middleware(limiter, "5/minute")

        async with AsyncClient(transport = ASGITransport(app = app),
                               base_url = "http://test") as client:
            for _ in range(5):
                await client.get(
                    "/api/test",
                    headers = {"X-Forwarded-For": "192.168.1.1"}
                )

            response1 = await client.get(
                "/api/test",
                headers = {"X-Forwarded-For": "192.168.1.1"}
            )

            response2 = await client.get(
                "/api/test",
                headers = {"X-Forwarded-For": "192.168.1.2"}
            )

            assert response1.status_code == HTTP_420_ENHANCE_YOUR_CALM
            assert response2.status_code == 200

        await limiter.close()


class TestAlgorithmIntegration:
    """
    Integration tests for different algorithms
    """
    @pytest.mark.asyncio
    async def test_sliding_window_algorithm(self) -> None:
        settings = RateLimiterSettings(ALGORITHM = Algorithm.SLIDING_WINDOW)
        storage = MemoryStorage()
        limiter = RateLimiter(settings = settings, storage = storage)
        await limiter.init()

        app = create_app_with_middleware(limiter, "5/minute")

        async with AsyncClient(transport = ASGITransport(app = app),
                               base_url = "http://test") as client:
            for _ in range(5):
                response = await client.get("/api/test")
                assert response.status_code == 200

            response = await client.get("/api/test")
            assert_420_response(response)

        await limiter.close()

    @pytest.mark.asyncio
    async def test_token_bucket_algorithm(self) -> None:
        settings = RateLimiterSettings(ALGORITHM = Algorithm.TOKEN_BUCKET)
        storage = MemoryStorage()
        limiter = RateLimiter(settings = settings, storage = storage)
        await limiter.init()

        app = create_app_with_middleware(limiter, "5/minute")

        async with AsyncClient(transport = ASGITransport(app = app),
                               base_url = "http://test") as client:
            for _ in range(5):
                response = await client.get("/api/test")
                assert response.status_code == 200

            response = await client.get("/api/test")
            assert_420_response(response)

        await limiter.close()

    @pytest.mark.asyncio
    async def test_fixed_window_algorithm(self) -> None:
        settings = RateLimiterSettings(ALGORITHM = Algorithm.FIXED_WINDOW)
        storage = MemoryStorage()
        limiter = RateLimiter(settings = settings, storage = storage)
        await limiter.init()

        app = create_app_with_middleware(limiter, "5/minute")

        async with AsyncClient(transport = ASGITransport(app = app),
                               base_url = "http://test") as client:
            for _ in range(5):
                response = await client.get("/api/test")
                assert response.status_code == 200

            response = await client.get("/api/test")
            assert_420_response(response)

        await limiter.close()
