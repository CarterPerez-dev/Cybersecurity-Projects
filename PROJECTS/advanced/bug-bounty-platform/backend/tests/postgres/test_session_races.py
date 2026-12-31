"""
©AngelaMos | 2026
test_session_races.py

Tests for sessions when two requests overlap

Most tests leave the first transaction open until the second request is
done or waits for a row lock. SQLite has none, so they need PostgreSQL.

Tests:
  A refresh token is spent once, however many requests send it
  A replay, logout or password change ends a session during its refresh
  After a change the old password opens no session and sets no password
  An account that is being deleted does not get a new password

Connects to:
  auth/service.py, user/service.py - the services under test
  conftest.py - UserFactory and RefreshTokenFactory
  postgres/conftest.py - finish_or_block, app_database and connection
"""

import asyncio
from datetime import (
    UTC,
    datetime,
    timedelta,
)
from uuid import UUID

import pytest
from httpx import (
    ASGITransport,
    AsyncClient,
    Response,
)
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncConnection

from auth.RefreshToken import RefreshToken
from auth.service import AuthService
from conftest import RefreshTokenFactory, UserFactory
from core.database import sessionmanager
from core.exceptions import (
    InvalidCredentials,
    TokenError,
    TokenRevokedError,
)
from factory import create_app
from user.repository import UserRepository
from user.service import UserService
from .conftest import finish_or_block


URL_REFRESH = "/v1/auth/refresh"

EMAIL = "victim@example.com"
PASSWORD = "TestPass123"
NEW_PASSWORD = "NewTestPass456"
STOLEN_PASSWORD = "ThiefPass456"

PARALLEL_REQUESTS = 8


@pytest.fixture
async def user_id(app_database: None) -> UUID:
    """
    Account in the database of the app
    """
    async with sessionmanager.session() as session:
        user = await UserFactory.create(session, email = EMAIL, password = PASSWORD)
    return user.id


async def open_session(user_id: UUID) -> str:
    """
    Store a refresh token for the account and return its raw value
    """
    async with sessionmanager.session() as session:
        user = await UserRepository.get_by_id(session, user_id)
        _, raw_token = await RefreshTokenFactory.create(session, user)
    return raw_token


async def refresh(token: str) -> str:
    """
    Exchange a refresh token in a transaction of its own
    """
    async with sessionmanager.session() as session:
        _, successor = await AuthService(session).refresh_tokens(token)
    return successor


async def change_password(user_id: UUID, new_password: str = NEW_PASSWORD) -> None:
    """
    Change the password in a transaction of its own
    """
    async with sessionmanager.session() as session:
        user = await UserRepository.get_by_id(session, user_id)
        await UserService(session).change_password(user, PASSWORD, new_password)


@pytest.mark.asyncio
async def test_refresh_token_cannot_be_spent_again_while_it_is_being_spent(
    user_id: UUID,
    connection: AsyncConnection,
):
    """
    A second exchange waits for the first one and then finds the token spent
    """
    token = await open_session(user_id)

    async with sessionmanager.session() as first:
        await AuthService(first).refresh_tokens(token)
        second = asyncio.create_task(refresh(token))
        await finish_or_block(second, connection)

    with pytest.raises(TokenError):
        await second


@pytest.mark.asyncio
async def test_simultaneous_requests_leave_one_working_session(user_id: UUID):
    """
    Of many requests with the same cookie one succeeds, and its session goes on
    """
    token = await open_session(user_id)

    async def send() -> Response:
        async with AsyncClient(
                transport = ASGITransport(app = create_app()),
                base_url = "http://test",
        ) as client:
            return await client.post(
                URL_REFRESH,
                headers = {"Cookie": f"refresh_token={token}"},
            )

    responses = await asyncio.gather(*[send() for _ in range(PARALLEL_REQUESTS)])

    winner, *others = sorted(responses, key = lambda response: response.status_code)
    assert winner.status_code == 200
    assert {response.status_code for response in others} == {401}
    assert await refresh(winner.cookies["refresh_token"])


@pytest.mark.asyncio
async def test_replay_ends_a_session_that_is_being_refreshed(
    user_id: UUID,
    connection: AsyncConnection,
):
    """
    A thief cannot outrun detection by refreshing at the same moment
    """
    stolen = await open_session(user_id)
    successor = await refresh(stolen)
    async with sessionmanager.session() as session:
        await session.execute(
            update(RefreshToken).where(RefreshToken.is_revoked).values(
                revoked_at = datetime.now(UTC) - timedelta(hours = 1)
            )
        )

    async with sessionmanager.session() as thief:
        _, last_token = await AuthService(thief).refresh_tokens(successor)
        replay = asyncio.create_task(refresh(stolen))
        await finish_or_block(replay, connection)

    with pytest.raises(TokenError):
        await replay
    with pytest.raises(TokenError):
        await refresh(last_token)


@pytest.mark.asyncio
async def test_logout_ends_a_session_that_is_being_refreshed(
    user_id: UUID,
    connection: AsyncConnection,
):
    """
    Signing out in one tab holds although another tab is refreshing
    """
    token = await open_session(user_id)

    async def logout() -> None:
        async with sessionmanager.session() as session:
            await AuthService(session).logout(token)

    async with sessionmanager.session() as other_tab:
        _, successor = await AuthService(other_tab).refresh_tokens(token)
        sign_out = asyncio.create_task(logout())
        await finish_or_block(sign_out, connection)

    await sign_out
    with pytest.raises(TokenError):
        await refresh(successor)


@pytest.mark.asyncio
async def test_password_change_ends_a_session_that_is_being_refreshed(
    user_id: UUID,
    connection: AsyncConnection,
):
    """
    A token issued while the password changes does not survive the change
    """
    token = await open_session(user_id)

    async with sessionmanager.session() as thief:
        _, successor = await AuthService(thief).refresh_tokens(token)
        change = asyncio.create_task(change_password(user_id))
        await finish_or_block(change, connection)

    await change
    with pytest.raises(TokenError):
        await refresh(successor)


@pytest.mark.asyncio
async def test_password_change_stops_a_login_with_the_old_password(
    user_id: UUID,
    connection: AsyncConnection,
):
    """
    A login that checked the old password does not open a session afterwards
    """
    async def login() -> None:
        async with sessionmanager.session() as session:
            await AuthService(session).login(EMAIL, PASSWORD)

    async with sessionmanager.session() as session:
        user = await UserRepository.get_by_id(session, user_id)
        await UserService(session).change_password(user, PASSWORD, NEW_PASSWORD)
        attempt = asyncio.create_task(login())
        await finish_or_block(attempt, connection)

    with pytest.raises(InvalidCredentials):
        await attempt


@pytest.mark.asyncio
async def test_password_change_stops_another_one_with_the_old_password(
    user_id: UUID,
    connection: AsyncConnection,
):
    """
    Whoever knows the old password cannot replace the new one a moment later
    """
    async with sessionmanager.session() as session:
        user = await UserRepository.get_by_id(session, user_id)
        await UserService(session).change_password(user, PASSWORD, NEW_PASSWORD)
        thief = asyncio.create_task(change_password(user_id, STOLEN_PASSWORD))
        await finish_or_block(thief, connection)

    with pytest.raises(TokenRevokedError):
        await thief
    async with sessionmanager.session() as session:
        await AuthService(session).login(EMAIL, NEW_PASSWORD)


@pytest.mark.asyncio
async def test_password_of_an_account_that_is_being_deleted_cannot_be_changed(
    user_id: UUID,
    connection: AsyncConnection,
):
    """
    The answer is the one that every later request with the token gets
    """
    async with sessionmanager.session() as session:
        await UserService(session).admin_delete_user(user_id)
        change = asyncio.create_task(change_password(user_id))
        await finish_or_block(change, connection)

    with pytest.raises(TokenError):
        await change
