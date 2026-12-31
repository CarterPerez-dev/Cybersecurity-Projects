"""
©AngelaMos | 2026
redis_manager.py

Async Redis connection lifecycle manager with module-level
singleton, and a circuit breaker for commands

RedisManager wraps redis.asyncio connection creation
(from_url with decode_responses), graceful close, client
property access, and PING health check. Every command has
REDIS_TIMEOUT_SECONDS to finish, because the pipeline waits
for Redis, and a server that accepts connections but does not
answer would stop it for good. The limit also ends a blocking
pubsub.listen(), so subscribers ask for messages in a loop.
The module exports redis_manager as a singleton used by the
lifespan and the endpoints

A request needs up to three commands on its way through the
pipeline. If each of them waited for its timeout, an outage
would leave hardly any time for detection. RedisBreaker
therefore sends no command for REDIS_RETRY_SECONDS after one
has failed. The pipeline and the alert dispatcher share one
breaker, so that a failure either of them sees counts for both

Connects to:
  config.py        - settings.redis_url
  factory.py       - connect/disconnect in lifespan, shares
                      one RedisBreaker
  api/websocket    - client for pub/sub
  api/health       - ping() for readiness probe
  api/models_api   - ping() before a retrain starts
  api/errors       - turns RedisUnavailableError into an answer
  core/ingestion/
    pipeline       - RedisBreaker for windowed features
  core/alerts/
    dispatcher     - RedisBreaker for alerts and samples
"""

import logging
import time
from collections.abc import Iterator
from contextlib import contextmanager

import redis.asyncio as aioredis
from redis.exceptions import RedisError

from app.config import settings


logger = logging.getLogger(__name__)

REDIS_TIMEOUT_SECONDS = 2.0
REDIS_RETRY_SECONDS = 5.0


class RedisUnavailableError(Exception):
    """
    Redis is gone or hangs, and what was asked for cannot do without it
    """
    def __init__(self) -> None:
        super().__init__("Redis cannot be reached")


class RedisBreaker:
    """
    Keeps requests from waiting one after another for a Redis that is down
    """
    def __init__(self) -> None:
        self._retry_at = 0.0
        self._failure = ""

    @contextmanager
    def guard(self) -> Iterator[None]:
        """
        Wrap a command. After one that failed, the next ones are not sent for a
        while and raise its error again
        """
        if time.monotonic() < self._retry_at:
            raise RedisError(self._failure)
        try:
            yield
        except RedisError as exc:
            self._failure = str(exc)
            self._retry_at = time.monotonic() + REDIS_RETRY_SECONDS
            raise


class RedisManager:
    """
    Async Redis connection lifecycle manager
    """
    def __init__(self) -> None:
        self._client: aioredis.Redis[str] | None = None

    async def connect(self) -> None:
        """
        Create the async Redis client from configured URL, and use it once
        so that a wrong address or password shows up in the log at startup
        """
        self._client = aioredis.from_url(
            settings.redis_url,
            decode_responses = True,
            socket_timeout = REDIS_TIMEOUT_SECONDS,
        )
        await self.ping()

    async def disconnect(self) -> None:
        """
        Close the Redis connection and release resources
        """
        if self._client:
            await self._client.aclose()  # type: ignore[attr-defined]
            self._client = None

    @property
    def client(self) -> aioredis.Redis[str] | None:
        """
        Return the active Redis client or None if not connected
        """
        return self._client

    async def ping(self) -> bool:
        """
        Check that Redis accepts commands, logging the reason if it does not
        """
        if not self._client:
            return False
        try:
            return await self._client.ping()
        except Exception as exc:
            logger.error("Redis cannot be used: %s", exc)
            return False


redis_manager = RedisManager()
