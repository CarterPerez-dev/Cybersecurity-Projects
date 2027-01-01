"""
©AngelaMos | 2026
redis_manager.py

Redis client for sessions and for passkey requests that are in progress

Sessions expire after 24 hours, pending registrations and sign-in challenges
after 10 minutes. A challenge is deleted by the same command that looks it up,
so it can only be answered once. A Redis that hangs is given up after a few
seconds.

Key exports:
  redis_manager - The instance that the app shares
  RegistrationContext - Names and user handle of a pending registration

Connects to:
  dependencies.py - creates, reads and deletes sessions
  auth_service.py - stores and takes challenges
  factory.py - opens and closes the connection and asks for its health
  outage.py - tells what the client raises from a mistake
  conftest.py - gives it a client that keeps everything in memory
"""

import json
import logging
from collections.abc import Awaitable
from typing import NamedTuple, cast

import redis.asyncio as redis
from redis.exceptions import RedisError
from webauthn.helpers import bytes_to_base64url, base64url_to_bytes

from app.config import (
    DATABASE_STEP_TIMEOUT_SECONDS,
    REDIS_MAX_CONNECTIONS,
    settings,
    SESSION_TTL_SECONDS,
    WEBAUTHN_CHALLENGE_TTL_SECONDS,
)


logger = logging.getLogger(__name__)

REG_CONTEXT_PREFIX = "webauthn:reg_ctx:"
AUTH_CHALLENGE_PREFIX = "webauthn:auth_challenge:"
SESSION_PREFIX = "session:"


class RegistrationContext(NamedTuple):
    """
    What a pending registration was started with
    """
    username: str
    display_name: str
    user_handle: bytes


class RedisManager:
    """
    Redis manager for WebAuthn challenges and session tokens
    """
    def __init__(self) -> None:
        """
        Start disconnected, until connect() opens the pool
        """
        self.pool: redis.ConnectionPool | None = None
        self.client: redis.Redis | None = None

    async def connect(self) -> None:
        """
        Establish Redis connection with connection pooling
        """
        if self.pool is not None:
            return

        self.pool = redis.ConnectionPool.from_url(
            str(settings.REDIS_URL),
            max_connections = REDIS_MAX_CONNECTIONS,
            decode_responses = False,
            socket_timeout = DATABASE_STEP_TIMEOUT_SECONDS,
        )
        self.client = redis.Redis(connection_pool = self.pool)

        await self._ping()
        logger.info("Connected to Redis")

    async def disconnect(self) -> None:
        """
        Close Redis connection
        """
        if self.client:
            await self.client.aclose()
        if self.pool:
            await self.pool.aclose()
        logger.info("Disconnected from Redis")

    async def is_healthy(self) -> bool:
        """
        Whether Redis answers right now
        """
        try:
            return await self._ping()
        except (RedisError, OSError, RuntimeError):
            return False

    async def _ping(self) -> bool:
        """
        Ping Redis, which raises an error when it is out of reach
        """
        return bool(await cast(Awaitable[bool], self._require_client().ping()))

    def _require_client(self) -> redis.Redis:
        """
        Return the active client or raise if not connected
        """
        if not self.client:
            raise RuntimeError("Redis client not connected")
        return self.client

    async def set_registration_context(
        self,
        challenge: bytes,
        context: RegistrationContext,
        ttl: int = WEBAUTHN_CHALLENGE_TTL_SECONDS,
    ) -> None:
        """
        Remember what a registration challenge was issued for

        Keyed by the challenge, so starting a registration for a name
        cannot disturb one that someone else already has in progress
        """
        payload = json.dumps(
            {
                "username": context.username,
                "display_name": context.display_name,
                "user_handle": bytes_to_base64url(context.user_handle),
            }
        )
        await self._require_client().setex(
            f"{REG_CONTEXT_PREFIX}{bytes_to_base64url(challenge)}",
            ttl,
            payload,
        )

    async def take_registration_context(
        self,
        challenge: bytes,
    ) -> RegistrationContext | None:
        """
        Retrieve and delete the registration context atomically
        """
        raw = await self._require_client(
        ).getdel(f"{REG_CONTEXT_PREFIX}{bytes_to_base64url(challenge)}")
        if raw is None:
            return None

        data = json.loads(raw)
        return RegistrationContext(
            username = data["username"],
            display_name = data["display_name"],
            user_handle = base64url_to_bytes(data["user_handle"]),
        )

    async def set_authentication_challenge(
        self,
        challenge: bytes,
        ttl: int = WEBAUTHN_CHALLENGE_TTL_SECONDS,
    ) -> None:
        """
        Store an authentication challenge keyed by the challenge bytes
        """
        client = self._require_client()
        key = f"{AUTH_CHALLENGE_PREFIX}{bytes_to_base64url(challenge)}"
        await client.set(key, b"1", ex = ttl, nx = True)

    async def take_authentication_challenge(
        self,
        challenge: bytes,
    ) -> bool:
        """
        Atomically verify and consume an authentication challenge
        """
        client = self._require_client()
        key = f"{AUTH_CHALLENGE_PREFIX}{bytes_to_base64url(challenge)}"
        return bool(await client.delete(key))

    async def create_session(
        self,
        token: str,
        user_id: str,
        ttl: int = SESSION_TTL_SECONDS,
    ) -> None:
        """
        Persist a session token bound to a user id with expiry
        """
        client = self._require_client()
        key = f"{SESSION_PREFIX}{token}"
        await client.setex(key, ttl, user_id)

    async def get_session_user(
        self,
        token: str,
    ) -> str | None:
        """
        Look up the user id for a session token if it is still valid
        """
        client = self._require_client()
        key = f"{SESSION_PREFIX}{token}"
        raw = await client.get(key)
        return None if raw is None else str(raw, "utf-8")

    async def delete_session(
        self,
        token: str,
    ) -> None:
        """
        Invalidate a session token
        """
        client = self._require_client()
        key = f"{SESSION_PREFIX}{token}"
        await client.delete(key)


redis_manager = RedisManager()
