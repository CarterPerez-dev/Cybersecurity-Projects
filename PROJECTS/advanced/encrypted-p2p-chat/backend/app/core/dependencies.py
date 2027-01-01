"""
©AngelaMos | 2026
dependencies.py

Sessions, and the dependencies that turn a cookie into a user

A session is a random token that Redis keeps for 24 hours together with a user
id, and that the browser holds in an HttpOnly cookie. Routes that need a user
depend on current_user(), which answers 401 if the token is unknown or expired
or the account was deactivated.

Key exports:
  current_user - Dependency for every route that needs a user
  issue_session, revoke_session - Start and end a session with its cookie
  user_for_session - The lookup itself, which the sockets call directly

Connects to:
  redis_manager.py, auth_service.py - store the tokens and load the user
  auth.py, encryption.py, rooms.py (api) - use the dependencies
  websocket.py (api), websocket_manager.py - check the session of a socket
"""

import secrets
from uuid import UUID

from fastapi import Cookie, Depends, HTTPException, Response, status
from sqlmodel.ext.asyncio.session import AsyncSession

from app.config import (
    SESSION_COOKIE_NAME,
    SESSION_TOKEN_BYTES,
    SESSION_TTL_SECONDS,
    settings,
)
from app.core.redis_manager import redis_manager
from app.models.Base import get_session
from app.models.User import User
from app.services.auth_service import auth_service


async def issue_session(response: Response, user: User) -> str:
    """
    Create a session token, persist it in Redis, and attach the cookie
    """
    token = secrets.token_urlsafe(SESSION_TOKEN_BYTES)
    await redis_manager.create_session(
        token = token,
        user_id = str(user.id),
        ttl = SESSION_TTL_SECONDS,
    )
    response.set_cookie(
        key = SESSION_COOKIE_NAME,
        value = token,
        max_age = SESSION_TTL_SECONDS,
        httponly = True,
        secure = settings.is_production,
        samesite = "lax",
        path = "/",
    )
    return token


async def revoke_session(response: Response, token: str | None) -> None:
    """
    Drop the session token from Redis and clear the cookie
    """
    if token:
        await redis_manager.delete_session(token)
    response.delete_cookie(
        key = SESSION_COOKIE_NAME,
        path = "/",
    )


async def user_for_session(session: AsyncSession, token: str | None) -> User | None:
    """
    The active user a session token belongs to, or nothing when the
    token is unknown, expired, or its account was deactivated
    """
    if not token:
        return None

    user_id = await redis_manager.get_session_user(token)
    if user_id is None:
        return None

    user = await auth_service.get_user_by_id(session, UUID(user_id))
    return user if user is not None and user.is_active else None


async def session_token_from_cookie(
    chat_session: str | None = Cookie(default = None,
                                      alias = SESSION_COOKIE_NAME),
) -> str | None:
    """
    Pass-through dependency to read the session cookie value
    """
    return chat_session


async def current_user(
    token: str | None = Depends(session_token_from_cookie),
    session: AsyncSession = Depends(get_session),
) -> User:
    """
    Resolve the user bound to the current session cookie or 401
    """
    user = await user_for_session(session, token)
    if user is None:
        raise HTTPException(
            status_code = status.HTTP_401_UNAUTHORIZED,
            detail = "Not authenticated",
        )
    return user
