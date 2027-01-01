"""
ⒸAngelaMos | 2025
security.py

Password hashing, tokens and the refresh cookie

Argon2 takes 64 MiB for each hash, so hashing waits for its own thread.
An unknown address costs a login the same work as a wrong password. A
stored hash that cannot be read answers like a wrong password too, but
leaves a line in the log. The access token is a JWT, the refresh token a
random string kept as a hash.

Key exports:
  hash_password, verify_password, verify_password_with_timing_safety - Argon2id
  create_access_token, decode_access_token - JWT with the token version
  create_refresh_token, hash_token, set_refresh_cookie - the refresh token

Connects to:
  config.py - reads SECRET_KEY and the lifetimes of the tokens
  logging.py - get_logger
  auth/service.py, auth/routes.py, user/service.py - passwords, tokens, cookie
  core/dependencies.py, rate_limit.py - call decode_access_token
"""

import asyncio
import hashlib
import secrets
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import (
    UTC,
    datetime,
    timedelta,
)
from typing import Any
from uuid import UUID

import jwt
from fastapi import Response
from pwdlib import PasswordHash
from pwdlib.exceptions import HashVerificationError, UnknownHashError

from config import (
    settings,
    PASSWORD_HASHING_THREADS,
    TokenType,
)
from .logging import get_logger


logger = get_logger(__name__)

password_hasher = PasswordHash.recommended()

password_threads = ThreadPoolExecutor(
    max_workers = PASSWORD_HASHING_THREADS,
    thread_name_prefix = "password",
)


async def run_in_password_thread[T](
    operation: Callable[...,
                        T],
    *args: str,
) -> T:
    """
    Run an Argon2 operation without blocking the async event loop

    Each one allocates 64 MiB, so they queue for a few threads of their own. The shared
    thread pool would run a burst of logins at once and use up the memory of the server
    """
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(password_threads, operation, *args)


async def hash_password(password: str) -> str:
    """
    Hash password using Argon2id
    """
    return await run_in_password_thread(password_hasher.hash, password)


async def verify_password(plain_password: str,
                          hashed_password: str) -> tuple[bool,
                                                         str | None]:
    """
    Verify password and check if rehash is needed

    Returns:
        Tuple of (is_valid, new_hash_if_needs_rehash)
        If password is valid but hash params are outdated, returns new hash
    """
    try:
        return await run_in_password_thread(
            password_hasher.verify_and_update,
            plain_password,
            hashed_password,
        )
    except (UnknownHashError, HashVerificationError) as error:
        logger.error(
            "password_hash_not_usable",
            reason = str(error.__cause__ or error),
        )
        return False, None


DUMMY_HASH = password_hasher.hash("dummy_password_for_timing_attack_prevention")


async def verify_password_with_timing_safety(
    plain_password: str,
    hashed_password: str | None,
) -> tuple[bool,
           str | None]:
    """
    Verify password with constant time behavior to prevent user enumeration

    If no hash is provided (user doesn't exist), still performs a dummy
    hash operation to prevent timing attacks
    """
    if hashed_password is None:
        await run_in_password_thread(
            password_hasher.verify,
            plain_password,
            DUMMY_HASH,
        )
        return False, None
    return await verify_password(plain_password, hashed_password)


def create_access_token(user_id: UUID, token_version: int) -> str:
    """
    Create a short lived access token
    """
    now = datetime.now(UTC)
    payload = {
        "sub": str(user_id),
        "type": TokenType.ACCESS.value,
        "token_version": token_version,
        "iat": now,
        "exp": now + timedelta(minutes = settings.ACCESS_TOKEN_EXPIRE_MINUTES),
    }

    return jwt.encode(
        payload,
        settings.SECRET_KEY.get_secret_value(),
        algorithm = settings.JWT_ALGORITHM,
    )


def create_refresh_token() -> tuple[str, str, datetime]:
    """
    Create a long lived refresh token

    Returns:
        Tuple of (raw_token, token_hash, expires_at)
        Raw token is sent to client, hash is stored in database
    """
    raw_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
    expires_at = datetime.now(UTC) + timedelta(
        days = settings.REFRESH_TOKEN_EXPIRE_DAYS
    )

    return raw_token, token_hash, expires_at


def decode_access_token(token: str) -> dict[str, Any]:
    """
    Decode and validate an access token

    Raises:
        jwt.InvalidTokenError: If token is invalid or expired
    """
    return jwt.decode(
        token,
        settings.SECRET_KEY.get_secret_value(),
        algorithms = [settings.JWT_ALGORITHM],
        options = {"require": ["exp",
                               "sub",
                               "iat",
                               "type",
                               "token_version"]},
    )


def hash_token(token: str) -> str:
    """
    Hash a token for secure storage
    """
    return hashlib.sha256(token.encode()).hexdigest()


def set_refresh_cookie(response: Response, token: str) -> None:
    """
    Set refresh token as HttpOnly cookie
    """
    response.set_cookie(
        key = "refresh_token",
        value = token,
        httponly = True,
        secure = settings.ENVIRONMENT.value != "development",
        samesite = "strict",
        max_age = settings.REFRESH_TOKEN_EXPIRE_DAYS * 24 * 60 * 60,
        path = "/",
    )


def clear_refresh_cookie(response: Response) -> None:
    """
    Clear refresh token cookie
    """
    response.delete_cookie(key = "refresh_token", path = "/")
