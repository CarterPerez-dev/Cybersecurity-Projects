"""
ⒸAngelaMos | 2025
redis_backend.py

Redis storage backend using atomic Lua scripts

All rate limit operations (sliding window increment, fixed window
increment, token bucket consume) run as Lua scripts inside Redis
for race-condition-free atomic execution. The scripts are
registered with redis-py, which calls them by hash with EVALSHA
and loads them again when Redis answers NOSCRIPT. That happens
on first use and after a restart or a failover.

Every failure becomes a StorageError, whether Redis is gone, hangs,
is out of memory or is a read-only replica. The limiter takes that
for an outage and counts somewhere else.

Too few connections are not an outage. A request that finds all of
them in use waits until another one is done, and only then it is known
what the wait was about. If a call to Redis has failed in the meantime,
this one fails as well. If none has and the wait was longer than
REDIS_SOCKET_TIMEOUT, Redis works, and the request ends with a
StorageBusyError.

A connection only works in the event loop that opened it, and only
that loop can close it. A server has one loop, but tests often start
one per test or per request. So each loop gets a session of its own,
and its connections are closed when it ends.

Key exports:
  RedisStorage - Redis-backed storage with from_settings(),
    connect(), check_all(), increment(), increment_fixed_window(),
    consume_token(), close(), health_check()

Connects to:
  base.py - extends BaseStorage
  exceptions.py - raises StorageConnectionError, StorageError and
    StorageBusyError
  types.py - imports WindowState, TokenBucketState, StorageType
"""
from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import (
    dataclass,
    field,
)
from itertools import chain
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

import redis.asyncio as redis
from redis.asyncio.connection import ConnectionPool
from redis.asyncio.retry import Retry
from redis.backoff import NoBackoff
from redis.commands.core import AsyncScript
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import RedisError
from fastapi_420.exceptions import (
    StorageBusyError,
    StorageConnectionError,
    StorageError,
)
from fastapi_420.storage.base import BaseStorage
from fastapi_420.types import (
    Algorithm,
    RateLimitResult,
    StorageType,
    TokenBucketState,
    WindowState,
)

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator

    from fastapi_420.config import StorageSettings


LUA_SCRIPTS = {
    path.stem: path.read_text()
    for path in (Path(__file__).parent / "lua").glob("*.lua")
}
BUCKET_FIELDS = ["tokens", "last_refill", "capacity", "refill_rate"]


@dataclass(slots = True)
class Session:
    """
    A Redis client and everything else that belongs to one event loop
    """
    client: redis.Redis[Any]
    scripts: dict[str, AsyncScript]
    closer: AsyncGenerator[None]
    free_connections: asyncio.Semaphore
    failed_at: float = 0.0


@dataclass
class RedisStorage(BaseStorage):
    """
    Redis storage backend with atomic Lua script operations

    Uses EVALSHA with cached script hashes for optimal performance
    All rate limiting operations are atomic to prevent race conditions
    """

    url: str = field(repr = False)
    max_connections: int = 100
    socket_timeout: float = 3.0
    retry_on_timeout: bool = False

    _sessions: dict[asyncio.AbstractEventLoop,
                    Session] = field(
                        default_factory = dict,
                        repr = False
                    )

    @classmethod
    def from_settings(cls, settings: StorageSettings) -> RedisStorage:
        """
        Create storage instance from settings
        """
        if settings.REDIS_URL is None:
            raise StorageConnectionError(
                backend = StorageType.REDIS,
                original_error = ValueError("REDIS_URL is required"),
            )

        return cls(
            url = str(settings.REDIS_URL),
            max_connections = settings.REDIS_MAX_CONNECTIONS,
            socket_timeout = settings.REDIS_SOCKET_TIMEOUT,
            retry_on_timeout = settings.REDIS_RETRY_ON_TIMEOUT,
        )

    async def connect(self) -> None:
        """
        Check that Redis answers

        Optional, because every call connects by itself if necessary
        """
        try:
            await self._call("connect", lambda session: session.client.ping())
        except StorageError as e:
            await self.close()
            raise StorageConnectionError(
                backend = StorageType.REDIS,
                original_error = e.original_error,
            ) from e

    async def _get_session(self) -> Session:
        """
        Get the client of this event loop, creating it and registering
        the scripts once

        This sends nothing. The pool opens a connection when it needs
        one, so the same client works again after an outage. A dropped
        connection is replaced at once, but a timeout is not repeated
        unless configured, because the request would wait twice
        """
        loop = asyncio.get_running_loop()
        session = self._sessions.get(loop)
        if session is None:
            for known_loop in list(self._sessions):
                if known_loop.is_closed():
                    self._sessions.pop(known_loop, None)

            pool: ConnectionPool[Any] = ConnectionPool.from_url(
                self.url,
                max_connections = self.max_connections,
                socket_timeout = self.socket_timeout,
                retry = Retry(NoBackoff(),
                              1,
                              (RedisConnectionError,
                               )),
                retry_on_timeout = self.retry_on_timeout,
                decode_responses = True,
            )
            client = redis.Redis(connection_pool = pool)
            scripts = {
                name: client.register_script(source)
                for name, source in LUA_SCRIPTS.items()
            }
            session = Session(
                client,
                scripts,
                _close_with_loop(pool),
                asyncio.Semaphore(pool.max_connections),
            )
            await anext(session.closer)
            self._sessions[loop] = session

        return session

    async def _call[Reply](
        self,
        operation: str,
        command: Callable[[Session],
                          Awaitable[Reply]],
    ) -> Reply:
        """
        Run a command on a free connection, and turn its failure into a
        StorageError
        """
        session = await self._get_session()
        started = time.monotonic()

        async with session.free_connections:
            self._judge_wait(session, operation, started)
            try:
                return await command(session)
            except (RedisError, OSError) as e:
                session.failed_at = time.monotonic()
                raise StorageError(
                    operation = operation,
                    backend = StorageType.REDIS,
                    original_error = e,
                ) from e

    def _judge_wait(self, session: Session, operation: str, started: float) -> None:
        """
        Raise the error of a request that waited for its connection in vain

        All others that waited get the connection next, one after the
        other, so none of them waits for a Redis that hangs
        """
        if session.failed_at >= started:
            raise StorageError(
                operation = operation,
                backend = StorageType.REDIS,
                original_error = RedisConnectionError(
                    "Redis failed while this request waited for a connection"
                ),
            )

        if time.monotonic() - started > self.socket_timeout:
            raise StorageBusyError(
                operation = operation,
                backend = StorageType.REDIS,
                connections = session.client.connection_pool.max_connections,
                waited = self.socket_timeout,
            )

    async def _execute_script(
        self,
        script_name: str,
        keys: list[str],
        args: list[float],
    ) -> list[tuple[int,
                    int,
                    str]]:
        """
        Execute a Lua script using EVALSHA
        """
        return await self._call(
            "execute_script",
            lambda session: session.scripts[script_name](keys = keys, args = args),
        )

    async def _count(
        self,
        algorithm: Algorithm,
        counters: Mapping[str,
                          tuple[float,
                                ...]],
        now: float,
    ) -> dict[str,
              RateLimitResult]:
        """
        Let the script of the algorithm decide about every counter
        """
        replies = await self._execute_script(
            algorithm.value,
            keys = list(counters),
            args = [now,
                    *chain.from_iterable(counters.values())],
        )

        results = {}
        for (key, numbers), reply in zip(counters.items(), replies, strict = True):
            allowed, remaining, reset_after = reply
            results[key] = RateLimitResult(
                allowed = bool(allowed),
                limit = int(numbers[0]),
                remaining = int(remaining),
                reset_after = float(reset_after),
                retry_after = None if allowed else float(reset_after),
            )
        return results

    async def get_window_state(
        self,
        key: str,
        window_seconds: int,
    ) -> WindowState:
        """
        Get current sliding window state
        """
        now = time.time()
        current_window = int(now // window_seconds)
        previous_window = current_window - 1

        current_key = f"{key}:{current_window}"
        previous_key = f"{key}:{previous_window}"

        current_count, previous_count = await self._call(
            "get_window_state",
            lambda session: session.client.mget(current_key, previous_key),
        )

        return WindowState(
            current_count = int(current_count or 0),
            previous_count = int(previous_count or 0),
            current_window = current_window,
            window_seconds = window_seconds,
        )

    async def get_token_bucket_state(
        self,
        key: str,
    ) -> TokenBucketState | None:
        """
        Get token bucket state if it exists
        """
        data = await self._call(
            "get_token_bucket_state",
            lambda session: session.client.hmget(f"{key}:bucket", BUCKET_FIELDS),
        )

        if None in data:
            return None

        return TokenBucketState(
            tokens = float(data[0]),  # type: ignore[arg-type]
            last_refill = float(data[1]),  # type: ignore[arg-type]
            capacity = int(data[2]),  # type: ignore[arg-type]
            refill_rate = float(data[3]),  # type: ignore[arg-type]
        )

    async def close(self) -> None:
        """
        Close the connections of this event loop

        If the app has others, their connections are closed when they end
        """
        session = self._sessions.pop(asyncio.get_running_loop(), None)
        if session:
            await session.closer.aclose()

    async def health_check(self) -> bool:
        """
        Check if Redis answers, even if it is too busy to answer this
        """
        try:
            await self._call("health_check", lambda session: session.client.ping())
        except StorageError as e:
            return isinstance(e, StorageBusyError)
        return True

    @property
    def storage_type(self) -> StorageType:
        """
        Return storage type identifier
        """
        return StorageType.REDIS

    @property
    def address(self) -> str:
        """
        Return where Redis listens, without the credentials in the URL
        """
        parts = urlsplit(self.url)
        return parts.netloc.rpartition("@")[2] or parts.path

    @property
    def is_connected(self) -> bool:
        """
        Check if there is a client whose event loop is not over
        """
        return any(not loop.is_closed() for loop in list(self._sessions))


async def _close_with_loop(pool: ConnectionPool[Any]) -> AsyncGenerator[None]:
    """
    Close the connections of a pool before their event loop is over

    A loop finishes its asynchronous generators when it ends. After that
    nobody could close the connections any more, and an app that starts
    a loop per request would run out of file descriptors.

    If a check still uses a connection, that one is closed afterwards
    """
    try:
        yield
    finally:
        await pool.update_active_connections_for_reconnect()  # type: ignore[attr-defined]
        await pool.disconnect(inuse_connections = False)
