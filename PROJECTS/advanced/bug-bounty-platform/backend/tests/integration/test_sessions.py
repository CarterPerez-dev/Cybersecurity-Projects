"""
©AngelaMos | 2026
test_sessions.py

Tests for what can happen to a session after the login

Using a refresh token again ends its session, except in the first seconds.
age_revocations moves the first use an hour back, so that no test waits.

Tests:
  A replayed token ends its own session, two tabs at the same moment do not
  A logout ends the session of one device, end_all_sessions those of all
  A password change keeps this device signed in and no other
  A login that only renews the hash of the password signs nobody out
  Expired tokens are deleted at the next login or refresh, spent ones stay
  The stored address comes from the connection, or from nginx

Connects to:
  auth/routes.py, auth/repository.py - the routes and the method under test
  RefreshToken.py - the stored tokens, read and changed directly
  conftest.py - proxied_client and RefreshTokenFactory
"""

from datetime import (
    UTC,
    datetime,
    timedelta,
)

from typing import Any
from collections.abc import Awaitable, Callable

import pytest
from httpx import AsyncClient, Response
from pwdlib.hashers.argon2 import Argon2Hasher
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from auth.RefreshToken import RefreshToken
from auth.repository import RefreshTokenRepository
from conftest import RefreshTokenFactory, UserFactory, bearer
from user.User import User


URL_LOGIN = "/v1/auth/login"
URL_REFRESH = "/v1/auth/refresh"
URL_LOGOUT = "/v1/auth/logout"
URL_ME = "/v1/auth/me"
URL_CHANGE_PASSWORD = "/v1/auth/change-password"

PASSWORD = "TestPass123"
NEW_PASSWORD = "NewTestPass456"

OUTDATED_HASHER = Argon2Hasher(time_cost = 1)


async def login(
    client: AsyncClient,
    user: User,
    headers: dict[str,
                  str] | None = None,
) -> str:
    """
    Sign in and return the refresh token of the new session
    """
    response = await client.post(
        URL_LOGIN,
        headers = headers,
        data = {
            "username": user.email,
            "password": PASSWORD,
        },
    )
    assert response.status_code == 200
    return response.cookies["refresh_token"]


async def refresh(client: AsyncClient, token: str) -> Response:
    """
    Exchange exactly this refresh token, whatever the client has stored
    """
    client.cookies.clear()
    return await client.post(
        URL_REFRESH,
        headers = {"Cookie": f"refresh_token={token}"},
    )


async def age_revocations(session: AsyncSession) -> None:
    """
    Move every revocation far enough back to count as a replay
    """
    await session.execute(
        update(RefreshToken).where(RefreshToken.is_revoked).values(
            revoked_at = datetime.now(UTC) - timedelta(hours = 1)
        )
    )
    await session.commit()


@pytest.mark.asyncio
async def test_replaying_a_spent_token_ends_the_session(
    client: AsyncClient,
    db_session: AsyncSession,
    test_user: User,
):
    """
    Whoever holds the successor of a replayed token is signed out too
    """
    stolen = await login(client, test_user)
    successor = (await refresh(client, stolen)).cookies["refresh_token"]
    await age_revocations(db_session)

    replay = await refresh(client, stolen)
    after_replay = await refresh(client, successor)

    assert replay.status_code == 401
    assert after_replay.status_code == 401


@pytest.mark.asyncio
async def test_replay_leaves_other_sessions_alone(
    client: AsyncClient,
    db_session: AsyncSession,
    test_user: User,
):
    """
    Only the session the replayed token belongs to ends
    """
    stolen = await login(client, test_user)
    other_device = await login(client, test_user)
    await refresh(client, stolen)
    await age_revocations(db_session)

    await refresh(client, stolen)

    assert (await refresh(client, other_device)).status_code == 200


@pytest.mark.asyncio
async def test_logout_leaves_the_other_devices_signed_in(
    client: AsyncClient,
    test_user: User,
):
    """
    Whoever signs out on a borrowed computer goes on working on their own
    """
    borrowed = await login(client, test_user)
    own = await login(client, test_user)
    client.cookies.clear()

    response = await client.post(
        URL_LOGOUT,
        headers = {"Cookie": f"refresh_token={borrowed}"},
    )

    assert response.status_code == 204
    assert (await refresh(client, borrowed)).status_code == 401
    assert (await refresh(client, own)).status_code == 200
    assert (await client.get(URL_ME, headers = bearer(test_user))).status_code == 200


@pytest.mark.asyncio
async def test_end_of_all_sessions_leaves_no_token_that_works(
    client: AsyncClient,
    db_session: AsyncSession,
    test_user: User,
):
    """
    A refresh token that is left would buy new access tokens, whatever happens to the old
    """
    colleague = await UserFactory.create(db_session)
    stolen = await login(client, test_user)
    others = await login(client, colleague)
    headers, others_headers = bearer(test_user), bearer(colleague)

    ended = await RefreshTokenRepository.end_all_sessions(db_session, test_user.id)

    assert ended == 1
    assert (await client.get(URL_ME, headers = headers)).status_code == 401
    assert (await refresh(client, stolen)).status_code == 401
    assert (await client.get(URL_ME, headers = others_headers)).status_code == 200
    assert (await refresh(client, others)).status_code == 200


@pytest.mark.asyncio
async def test_login_that_renews_an_outdated_hash_signs_nobody_out(
    client: AsyncClient,
    db_session: AsyncSession,
    test_user: User,
):
    """
    The password is still the one with which all other devices have signed in
    """
    outdated = OUTDATED_HASHER.hash(PASSWORD)
    test_user.hashed_password = outdated
    await db_session.flush()
    other_device = bearer(test_user)

    await login(client, test_user)

    await db_session.refresh(test_user)
    assert test_user.hashed_password != outdated
    assert (await client.get(URL_ME, headers = other_device)).status_code == 200


@pytest.mark.asyncio
async def test_token_sent_twice_at_once_keeps_the_session(
    client: AsyncClient,
    test_user: User,
):
    """
    Two tabs sharing the cookie can both send it without being signed out
    """
    shared = await login(client, test_user)

    first_tab = await refresh(client, shared)
    second_tab = await refresh(client, shared)
    after_both = await refresh(client, first_tab.cookies["refresh_token"])

    assert first_tab.status_code == 200
    assert second_tab.status_code == 401
    assert after_both.status_code == 200


@pytest.mark.asyncio
async def test_password_change_ends_other_sessions(
    client: AsyncClient,
    test_user: User,
    auth_headers: dict[str,
                       str],
):
    """
    A refresh token issued before the change cannot be exchanged after it
    """
    other_device = await login(client, test_user)

    response = await client.post(
        URL_CHANGE_PASSWORD,
        headers = auth_headers,
        json = {
            "current_password": PASSWORD,
            "new_password": NEW_PASSWORD,
        },
    )

    assert response.status_code == 204
    assert (await refresh(client, other_device)).status_code == 401


@pytest.mark.asyncio
async def test_password_change_keeps_this_device_signed_in(
    client: AsyncClient,
    test_user: User,
    auth_headers: dict[str,
                       str],
):
    """
    The device that changed the password continues with a new refresh token
    """
    before = await login(client, test_user)

    response = await client.post(
        URL_CHANGE_PASSWORD,
        headers = auth_headers,
        json = {
            "current_password": PASSWORD,
            "new_password": NEW_PASSWORD,
        },
    )

    after = response.cookies["refresh_token"]
    assert after != before
    assert (await refresh(client, after)).status_code == 200


@pytest.mark.asyncio
@pytest.mark.parametrize("action", [login, refresh])
async def test_expired_tokens_are_deleted_when_the_user_comes_back(
    client: AsyncClient,
    db_session: AsyncSession,
    test_user: User,
    action: Callable[...,
                     Awaitable[Any]],
):
    """
    Spent tokens stay until they expire, because their reuse has to be recognized
    """
    expired, _ = await RefreshTokenFactory.create(
        db_session,
        test_user,
        expires_delta = timedelta(days = -1),
    )
    spent, _ = await RefreshTokenFactory.create(
        db_session,
        test_user,
        is_revoked = True,
    )
    _, current = await RefreshTokenFactory.create(db_session, test_user)

    await action(client, test_user if action is login else current)

    kept = set(await db_session.scalars(select(RefreshToken.id)))
    assert spent.id in kept
    assert expired.id not in kept


@pytest.mark.asyncio
async def test_session_address_cannot_be_chosen_by_the_visitor(
    client: AsyncClient,
    db_session: AsyncSession,
    test_user: User,
):
    """
    The address comes from the connection, whatever a header claims
    """
    for claim in ("8.8.8.8", "9" * 60):
        await login(client, test_user, {"X-Forwarded-For": claim})

    addresses = await db_session.scalars(select(RefreshToken.ip_address))
    assert set(addresses) == {"127.0.0.1"}


@pytest.mark.asyncio
async def test_session_address_is_the_visitor_and_not_nginx(
    proxied_client: AsyncClient,
    db_session: AsyncSession,
    test_user: User,
):
    """
    Behind nginx the address is the one nginx saw
    """
    await login(proxied_client, test_user, {"X-Forwarded-For": "203.0.113.9"})

    addresses = await db_session.scalars(select(RefreshToken.ip_address))
    assert set(addresses) == {"203.0.113.9"}
