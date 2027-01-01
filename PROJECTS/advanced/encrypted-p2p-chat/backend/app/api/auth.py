"""
©AngelaMos | 2026
auth.py

Routes for registering, signing in and out, and finding users

Registering and signing in take two requests each. The first returns WebAuthn
options with a challenge, the second checks the answer of the passkey and starts
a session. /auth/me says who is signed in. Signing out ends the session and
closes its sockets. Both flows and the search are limited per client address.

Connects to:
  auth_service.py - does the work behind both flows and the search
  dependencies.py - sets, reads and clears the session cookie
  websocket_manager.py - end_session() closes the sockets
  rate_limit.py - counts the requests
  auth.py (schemas) - request and response models
  api-client.ts - calls the routes from the browser
"""

from typing import Any

from fastapi import APIRouter, Depends, Request, Response, status
from sqlmodel.ext.asyncio.session import AsyncSession

from app.config import (
    RATE_LIMIT_AUTH_BEGIN,
    RATE_LIMIT_AUTH_COMPLETE,
    RATE_LIMIT_REGISTER_BEGIN,
    RATE_LIMIT_USER_SEARCH,
)
from app.core.dependencies import (
    current_user,
    issue_session,
    revoke_session,
    session_token_from_cookie,
)
from app.core.rate_limit import limiter
from app.core.websocket_manager import connection_manager
from app.models.Base import get_session
from app.models.User import User
from app.schemas.auth import (
    AuthenticationBeginRequest,
    AuthenticationCompleteRequest,
    RegistrationBeginRequest,
    RegistrationCompleteRequest,
    UserResponse,
    UserSearchRequest,
    UserSearchResponse,
)
from app.services.auth_service import auth_service


router = APIRouter(prefix = "/auth", tags = ["authentication"])


@router.post("/register/begin", status_code = status.HTTP_200_OK)
@limiter.limit(RATE_LIMIT_REGISTER_BEGIN)
async def register_begin(
    request: Request,
    body: RegistrationBeginRequest,
    session: AsyncSession = Depends(get_session),
) -> dict[str,
          Any]:
    """
    Begin WebAuthn passkey registration flow
    """
    return await auth_service.begin_registration(session, body)


@router.post("/register/complete", status_code = status.HTTP_201_CREATED)
@limiter.limit(RATE_LIMIT_AUTH_COMPLETE)
async def register_complete(
    request: Request,
    body: RegistrationCompleteRequest,
    response: Response,
    session: AsyncSession = Depends(get_session),
) -> UserResponse:
    """
    Complete WebAuthn passkey registration and start a session
    """
    user = await auth_service.complete_registration(session, body)
    await issue_session(response, user)
    return UserResponse.model_validate(user)


@router.post("/authenticate/begin", status_code = status.HTTP_200_OK)
@limiter.limit(RATE_LIMIT_AUTH_BEGIN)
async def authenticate_begin(
    request: Request,
    body: AuthenticationBeginRequest,
    session: AsyncSession = Depends(get_session),
) -> dict[str,
          Any]:
    """
    Begin WebAuthn passkey authentication flow
    """
    return await auth_service.begin_authentication(session, body)


@router.post("/authenticate/complete", status_code = status.HTTP_200_OK)
@limiter.limit(RATE_LIMIT_AUTH_COMPLETE)
async def authenticate_complete(
    request: Request,
    body: AuthenticationCompleteRequest,
    response: Response,
    session: AsyncSession = Depends(get_session),
) -> UserResponse:
    """
    Complete WebAuthn passkey authentication and start a session
    """
    user = await auth_service.complete_authentication(session, body)
    await issue_session(response, user)
    return UserResponse.model_validate(user)


@router.get("/me", status_code = status.HTTP_200_OK)
async def me(user: User = Depends(current_user)) -> UserResponse:
    """
    Return the user bound to the current session
    """
    return UserResponse.model_validate(user)


@router.post("/logout", status_code = status.HTTP_204_NO_CONTENT)
async def logout(
    response: Response,
    token: str | None = Depends(session_token_from_cookie),
) -> None:
    """
    Invalidate the current session, its cookie and its open sockets
    """
    await revoke_session(response, token)
    if token:
        connection_manager.end_session(token)


@router.post("/users/search", status_code = status.HTTP_200_OK)
@limiter.limit(RATE_LIMIT_USER_SEARCH)
async def search_users(
    request: Request,
    body: UserSearchRequest,
    user: User = Depends(current_user),
    session: AsyncSession = Depends(get_session),
) -> UserSearchResponse:
    """
    Search for users by username or display name
    """
    users = await auth_service.search_users(
        session,
        body.query,
        body.limit,
        exclude_user_id = user.id,
    )
    return UserSearchResponse(users = [UserResponse.model_validate(u) for u in users])
