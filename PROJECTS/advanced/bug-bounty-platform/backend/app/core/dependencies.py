"""
ⒸAngelaMos | 2025
dependencies.py

Types that routes declare to get the user, the session or a page number

The user is loaded from the database on every request, so a deleted or
suspended account, a lost role and a raised token version count at once,
whatever the token says.

Key exports:
  CurrentUser, OptionalUser - the signed-in user, or None for a visitor
  RequireRole - the signed-in user, if the role is one of those given
  DBSession, ClientIP, PageNumber, PageSize - session, address, page limits

Connects to:
  security.py, user/repository.py - decode the token, load the user
  database.py - get_db_session, the source of DBSession
  routes.py, dependencies.py of each module - use these types
"""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

import jwt
from fastapi import Depends, Query, Request
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.ext.asyncio import AsyncSession

from config import (
    settings,
    API_VERSION,
    INTEGER_MAX,
    TokenType,
    UserRole,
)
from .database import get_db_session
from .exceptions import (
    InactiveUser,
    PermissionDenied,
    TokenError,
    TokenRevokedError,
)
from user.User import User
from .security import decode_access_token
from user.repository import UserRepository


TOKEN_URL = f"{API_VERSION}/auth/login"

oauth2_scheme = OAuth2PasswordBearer(
    tokenUrl = TOKEN_URL,
    auto_error = True,
)

oauth2_scheme_optional = OAuth2PasswordBearer(
    tokenUrl = TOKEN_URL,
    auto_error = False,
)

DBSession = Annotated[AsyncSession, Depends(get_db_session, scope = "function")]

PageNumber = Annotated[int, Query(ge = 1, le = INTEGER_MAX)]
PageSize = Annotated[int, Query(ge = 1, le = settings.PAGINATION_MAX_SIZE)]


async def get_current_user(
    token: Annotated[str,
                     Depends(oauth2_scheme)],
    db: DBSession,
) -> User:
    """
    Validate access token and return current user
    """
    try:
        payload = decode_access_token(token)
    except jwt.InvalidTokenError as e:
        raise TokenError(message = str(e)) from e

    if payload.get("type") != TokenType.ACCESS.value:
        raise TokenError(message = "Invalid token type")

    user_id = UUID(payload["sub"])
    user = await UserRepository.get_by_id(db, user_id)

    if user is None:
        raise TokenError()

    if payload.get("token_version") != user.token_version:
        raise TokenRevokedError()

    return user


async def get_current_active_user(
    user: Annotated[User,
                    Depends(get_current_user)],
) -> User:
    """
    Ensure user is active
    """
    if not user.is_active:
        raise InactiveUser()
    return user


async def get_optional_user(
    token: Annotated[str | None,
                     Depends(oauth2_scheme_optional)],
    db: DBSession,
) -> User | None:
    """
    Return current active user if authenticated, None otherwise
    """
    if token is None:
        return None

    try:
        payload = decode_access_token(token)
        if payload.get("type") != TokenType.ACCESS.value:
            return None
        user_id = UUID(payload["sub"])
        user = await UserRepository.get_by_id(db, user_id)
        if (user and user.is_active
                and user.token_version == payload.get("token_version")):
            return user
    except (jwt.InvalidTokenError, ValueError):
        pass

    return None


class RequireRole:
    """
    Dependency class to check user role
    """
    def __init__(self, *allowed_roles: UserRole) -> None:
        self.allowed_roles = allowed_roles

    async def __call__(
        self,
        user: Annotated[User,
                        Depends(get_current_active_user)],
    ) -> User:
        if user.role not in self.allowed_roles:
            raise PermissionDenied(
                message =
                f"Requires one of roles: {', '.join(r.value for r in self.allowed_roles)}",
            )
        return user


CurrentUser = Annotated["User", Depends(get_current_active_user)]
OptionalUser = Annotated["User | None", Depends(get_optional_user)]


def get_client_ip(request: Request) -> str:
    """
    Get client IP, which the server has already taken from its trusted proxy
    """
    return request.client.host if request.client else "unknown"


ClientIP = Annotated[str, Depends(get_client_ip)]
