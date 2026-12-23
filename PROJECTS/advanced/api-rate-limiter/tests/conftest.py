"""
ⒸAngelaMos | 2025
conftest.py

Shared pytest fixtures and test factories for the test suite

Defines constants for test data (IPs, tokens, window sizes), four
factory classes (RequestFactory, FingerprintFactory, RuleFactory and
ResultFactory), and helper functions that wrap an app, send requests to
one and check what comes back. The redis_server fixture runs the real Lua
scripts inside an in-process Redis, and the storage fixture runs a
test on that Redis and in memory. The redis_url fixture puts a socket
in front of an in-process Redis.

Tests:
  Provides the clock, both storages, the delays of SlowDownMiddleware,
  requests, fingerprints, rules and tokens
"""
from __future__ import annotations

import threading
from collections.abc import (
    AsyncGenerator,
    Awaitable,
    Callable,
    Generator,
    Iterable,
)
from types import SimpleNamespace
from typing import Any

import jwt
import pytest
import time_machine
from fakeredis import FakeAsyncRedisConnection, FakeServer, TcpFakeServer
from fastapi import FastAPI, Request
from httpx import ASGITransport, AsyncClient, Response
from redis.asyncio.connection import ConnectionPool

from fastapi_420 import middleware
from fastapi_420.exceptions import HTTP_420_ENHANCE_YOUR_CALM
from fastapi_420.storage import MemoryStorage, RedisStorage, Storage
from fastapi_420.types import (
    Algorithm,
    FingerprintData,
    RateLimitResult,
    RateLimitRule,
)


WINDOW_SECOND = 1
WINDOW_MINUTE = 60
WINDOW_HOUR = 3600
WINDOW_DAY = 86400

DEFAULT_LIMIT_REQUESTS = 100
DEFAULT_LIMIT_WINDOW = WINDOW_MINUTE

TEST_IP_V4 = "192.168.1.100"
TEST_IP_V4_PRIVATE = "10.0.0.1"
TEST_IP_V6 = "2001:0db8:85a3:08d3:1319:8a2e:0370:7334"
TEST_IP_LOCALHOST = "127.0.0.1"

TEST_USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
TEST_ACCEPT_LANGUAGE = "en-US,en;q=0.9"
TEST_ACCEPT_ENCODING = "gzip, deflate, br"

TEST_JWT_TOKEN = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzEyMyIsImV4cCI6OTk5OTk5OTk5OX0.signature"
TEST_JWT_SUBJECT = "user_123"
TEST_JWT_SECRET = "0123456789abcdef0123456789abcdef"
TEST_API_KEY = "sk-test-api-key-12345"
TEST_SESSION_ID = "sess_abc123def456"

TEST_ENDPOINT = "/api/v1/test"
TEST_METHOD = "GET"
TEST_PEER = "203.0.113.50"
TEST_PORT = 50000

FROZEN_TIME = 1_800_000_000.0
FAKE_REDIS_URL = "redis://redis.test:6379/0"

CIRCUIT_WINDOW = WINDOW_MINUTE
CIRCUIT_RECOVERY = 30

KEY_PREFIX = "ratelimit"
KEY_VERSION = "v1"

ALGORITHMS = list(Algorithm)


class RequestFactory:
    """
    Factory for creating mock Starlette Request objects
    """
    @staticmethod
    def create(
        method: str = TEST_METHOD,
        path: str = TEST_ENDPOINT,
        client_ip: str | None = TEST_IP_V4,
        headers: dict[str,
                      str | None] | None = None,
        query_params: dict[str,
                           str] | None = None,
        cookies: dict[str,
                      str] | None = None,
        repeated_headers: list[tuple[str,
                                     str]] | None = None,
    ) -> Request:
        """
        Create a mock Request with configurable parameters

        A client_ip of None is what a server on a unix socket reports. A
        header of None is not sent, which leaves out one of the defaults
        """
        all_headers = {
            "host": "localhost",
            "user-agent": TEST_USER_AGENT,
            "accept": "*/*",
            "accept-language": TEST_ACCEPT_LANGUAGE,
            "accept-encoding": TEST_ACCEPT_ENCODING,
            **(headers or {}),
        }
        header_list = [
            (name.lower().encode(),
             value.encode())
            for name, value in [*all_headers.items(), *(repeated_headers or [])]
            if value is not None
        ]
        query_string = "&".join(f"{k}={v}" for k, v in (query_params or {}).items())

        request = Request(
            {
                "type": "http",
                "method": method,
                "path": path,
                "query_string": query_string.encode(),
                "headers": header_list,
                "client": (client_ip,
                           TEST_PORT) if client_ip else None,
            }
        )
        if cookies:
            request._cookies = cookies

        return request

    @staticmethod
    def with_auth(
        auth_type: str = "bearer",
        token: str = TEST_JWT_TOKEN,
        **kwargs: Any,
    ) -> Request:
        """
        Create request with a bearer token or an API key
        """
        headers = {"authorization": f"Bearer {token}"}
        if auth_type == "api_key":
            headers = {"x-api-key": token}

        return RequestFactory.create(headers = headers, **kwargs)

    @staticmethod
    def with_forwarded_for(forwarded_ips: list[str], client_ip: str) -> Request:
        """
        Create request that passed the given addresses on its way
        """
        return RequestFactory.create(
            client_ip = client_ip,
            headers = {"x-forwarded-for": ", ".join(forwarded_ips)},
        )


class FingerprintFactory:
    """
    Factory for creating FingerprintData instances
    """
    @staticmethod
    def create(ip: str = TEST_IP_V4, **fields: Any) -> FingerprintData:
        """
        Create FingerprintData with sensible defaults
        """
        defaults = {
            "ip_normalized": ip,
            "user_agent": TEST_USER_AGENT,
            "accept_language": TEST_ACCEPT_LANGUAGE,
            "accept_encoding": TEST_ACCEPT_ENCODING,
        }
        return FingerprintData(ip = ip, **{**defaults, **fields})

    @staticmethod
    def anonymous(**fields: Any) -> FingerprintData:
        """
        Create anonymous fingerprint (no auth)
        """
        return FingerprintFactory.create(auth_identifier = None, **fields)


class RuleFactory:
    """
    Factory for creating RateLimitRule instances
    """
    @staticmethod
    def create(
        requests: int = DEFAULT_LIMIT_REQUESTS,
        window_seconds: int = DEFAULT_LIMIT_WINDOW,
    ) -> RateLimitRule:
        """
        Create RateLimitRule with defaults
        """
        return RateLimitRule(requests = requests, window_seconds = window_seconds)

    @staticmethod
    def per_minute(requests: int = 100) -> RateLimitRule:
        """
        Create a rule with a window of one minute
        """
        return RateLimitRule(requests = requests, window_seconds = WINDOW_MINUTE)

    @staticmethod
    def per_hour(requests: int = 1000) -> RateLimitRule:
        """
        Create a rule with a window of one hour
        """
        return RateLimitRule(requests = requests, window_seconds = WINDOW_HOUR)

    @staticmethod
    def per_day(requests: int = 10000) -> RateLimitRule:
        """
        Create a rule with a window of one day
        """
        return RateLimitRule(requests = requests, window_seconds = WINDOW_DAY)


class ResultFactory:
    """
    Factory for creating RateLimitResult instances
    """
    @staticmethod
    def allowed(limit: int = DEFAULT_LIMIT_REQUESTS) -> RateLimitResult:
        """
        Create the result of the first request of a client
        """
        return RateLimitResult(
            allowed = True,
            limit = limit,
            remaining = limit - 1,
            reset_after = WINDOW_MINUTE,
        )

    @staticmethod
    def denied(limit: int = DEFAULT_LIMIT_REQUESTS) -> RateLimitResult:
        """
        Create the result of a request that is over the limit
        """
        return RateLimitResult(
            allowed = False,
            limit = limit,
            remaining = 0,
            reset_after = WINDOW_MINUTE,
            retry_after = WINDOW_MINUTE,
        )


@pytest.fixture
def frozen_time() -> Generator[time_machine.Traveller]:
    """
    Stop the clock at the start of an hour
    """
    with time_machine.travel(FROZEN_TIME, tick = False) as clock:
        yield clock


@pytest.fixture
def delays(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """
    List how long SlowDownMiddleware waits, without waiting
    """
    waits: list[float] = []

    async def record(seconds: float) -> None:
        """
        Note how long the middleware would wait
        """
        waits.append(seconds)

    monkeypatch.setattr(middleware, "asyncio", SimpleNamespace(sleep = record))
    return waits


@pytest.fixture
def redis_server(monkeypatch: pytest.MonkeyPatch) -> FakeServer:
    """
    Connect every RedisStorage to one in-process Redis
    """
    server = FakeServer()
    from_url = ConnectionPool.from_url.__func__

    def connect_in_process(
        pool_class: type[ConnectionPool],
        url: str,
        **options: Any,
    ) -> ConnectionPool:
        """
        Create the pool that was asked for, connected to the in-process Redis
        """
        return from_url(
            pool_class,
            url,
            connection_class = FakeAsyncRedisConnection,
            server = server,
            **options,
        )

    monkeypatch.setattr(ConnectionPool, "from_url", classmethod(connect_in_process))
    return server


@pytest.fixture
def redis_url() -> Generator[str]:
    """
    Serve an in-process Redis on a socket of this machine
    """
    with TcpFakeServer((TEST_IP_LOCALHOST, 0)) as server:
        threading.Thread(
            target = server.serve_forever,
            kwargs = {
                "poll_interval": 0.01
            },
        ).start()
        yield f"redis://{TEST_IP_LOCALHOST}:{server.server_address[1]}/0"
        server.shutdown()


@pytest.fixture(params = ["memory", "redis"])
async def storage(
    request: pytest.FixtureRequest,
    redis_server: FakeServer,
) -> AsyncGenerator[Storage]:
    """
    Create each storage backend in turn
    """
    backend: Storage = MemoryStorage()
    if request.param == "redis":
        backend = RedisStorage(url = FAKE_REDIS_URL)
    yield backend
    await backend.close()


def signed_token(
    subject: str | int | None = TEST_JWT_SUBJECT,
    secret: str = TEST_JWT_SECRET,
    **claims: Any,
) -> str:
    """
    Create a JWT with a real signature
    """
    return jwt.encode({"sub": subject, **claims}, secret, algorithm = "HS256")


def hide(app: Any) -> Any:
    """
    Wrap an app in a function, which does not show what it wraps
    """
    async def wrapper(
        scope: Any,
        receive: Callable[[],
                          Awaitable[Any]],
        send: Callable[[Any],
                       Awaitable[None]],
    ) -> None:
        await app(scope, receive, send)

    return wrapper


def rewrite(app: Any, **changes: Any) -> Any:
    """
    Wrap an app in middleware that changes what every request asks for
    """
    async def wrapper(
        scope: Any,
        receive: Callable[[],
                          Awaitable[Any]],
        send: Callable[[Any],
                       Awaitable[None]],
    ) -> None:
        if scope["type"] == "http":
            scope.update(changes)
        await app(scope, receive, send)

    return wrapper


async def get_responses(
    app: FastAPI,
    paths: Iterable[str],
    method: str = "GET",
    client_ip: str = TEST_PEER,
    root_path: str = "",
    **options: Any,
) -> list[Response]:
    """
    Request each path in turn from one address

    With a root_path the app gets what it would get from a server that was
    started with it, and that puts it in front of every path
    """
    transport = ASGITransport(
        app = app,
        root_path = root_path,
        client = (client_ip,
                  TEST_PORT),
    )
    async with AsyncClient(transport = transport, base_url = "http://test") as client:
        return [
            await client.request(method,
                                 f"{root_path}{path}",
                                 **options) for path in paths
        ]


async def get_statuses(
    app: FastAPI,
    paths: Iterable[str],
    method: str = "GET",
    client_ip: str = TEST_PEER,
    **options: Any,
) -> list[int]:
    """
    Request each path in turn from one address and list the statuses
    """
    responses = await get_responses(app, paths, method, client_ip, **options)
    return [response.status_code for response in responses]


def assert_rate_limit_headers(
    headers: dict[str,
                  str],
    expected_limit: int | None = None,
) -> None:
    """
    Assert rate limit headers are present and valid
    """
    lower_headers = {k.lower(): v for k, v in headers.items()}

    assert "ratelimit-limit" in lower_headers
    assert "ratelimit-remaining" in lower_headers
    assert "ratelimit-reset" in lower_headers

    if expected_limit is not None:
        assert int(lower_headers["ratelimit-limit"]) == expected_limit

    assert int(lower_headers["ratelimit-remaining"]) >= 0
    assert int(lower_headers["ratelimit-reset"]) >= 0


def assert_420_response(response: Response) -> None:
    """
    Assert response is HTTP 420 and says when to come back
    """
    assert response.status_code == HTTP_420_ENHANCE_YOUR_CALM
    assert int(response.headers["Retry-After"]) >= 1
