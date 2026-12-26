"""
©AngelaMos | 2026
deps.py

FastAPI dependency injection providers for API key
authentication and async database sessions

require_api_key checks the X-API-Key header against
settings.api_key in constant time, returning 401 if
mismatched (no-op when api_key is unconfigured). Every
router except health and websocket depends on it.
get_session yields an AsyncSession from the app-level
session_factory stored on app.state during lifespan
initialization

Connects to:
  config.py  - settings.api_key
  factory.py - app.state.session_factory
  api/       - injected via Depends() in route handlers
"""

import hmac
from collections.abc import AsyncIterator

from fastapi import Header, HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings


def require_api_key(
    x_api_key: str | None = Header(default = None,
                                   alias = "X-API-Key"),
) -> None:
    """
    Enforce API key authentication when api_key is configured in settings
    """
    if not settings.api_key:
        return
    given = (x_api_key or "").encode()
    if not hmac.compare_digest(given, settings.api_key.encode()):
        raise HTTPException(status_code = 401, detail = "Invalid API key")


async def get_session(request: Request) -> AsyncIterator[AsyncSession]:
    """
    Yield an async database session from
    the application's session factory
    """
    factory = request.app.state.session_factory
    async with factory() as session:
        yield session
