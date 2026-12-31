"""
©AngelaMos | 2025
test_auth.py

Tests for login, refresh, logout and password changes

They send what a browser would send, and ask the API afterwards whether a
session still works. Tokens that are used twice are in test_sessions.py,
and requests that overlap in test_session_races.py.

Tests:
  Login needs the right password and an active account
  A refresh fails if its token is missing, expired or revoked
  Logout ends a user's only session, logout-all every session of the user
  A password change needs the current password and ends the access token

Connects to:
  auth/routes.py - the routes under test
  conftest.py - users, headers, and refresh tokens in each state
"""

import pytest
from httpx import AsyncClient, Response
from sqlalchemy.ext.asyncio import AsyncSession

from conftest import RefreshTokenFactory, UserFactory
from user.User import User
from auth.RefreshToken import RefreshToken


URL_LOGIN = "/v1/auth/login"
URL_REFRESH = "/v1/auth/refresh"
URL_LOGOUT = "/v1/auth/logout"
URL_LOGOUT_ALL = "/v1/auth/logout-all"
URL_ME = "/v1/auth/me"
URL_CHANGE_PASSWORD = "/v1/auth/change-password"


def clears_the_cookie(response: Response) -> bool:
    """
    Check if the browser is told to forget its refresh token
    """
    cookie = response.headers.get("Set-Cookie", "")
    return cookie.startswith('refresh_token="";') and "Max-Age=0" in cookie


@pytest.mark.asyncio
async def test_login_success(client: AsyncClient, test_user: User):
    """
    Valid credentials return access token and set refresh cookie
    """
    response = await client.post(
        URL_LOGIN,
        data = {
            "username": test_user.email,
            "password": "TestPass123",
        },
    )

    assert response.status_code == 200
    data = response.json()
    assert "access_token" in data
    assert data["token_type"] == "bearer"
    assert "user" in data
    assert data["user"]["email"] == test_user.email
    assert "refresh_token" in response.cookies


@pytest.mark.asyncio
async def test_login_invalid_password(client: AsyncClient, test_user: User):
    """
    Wrong password returns 401
    """
    response = await client.post(
        URL_LOGIN,
        data = {
            "username": test_user.email,
            "password": "WrongPassword123",
        },
    )

    assert response.status_code == 401


@pytest.mark.asyncio
async def test_login_invalid_email(client: AsyncClient):
    """
    Non-existent email returns 401
    """
    response = await client.post(
        URL_LOGIN,
        data = {
            "username": "nonexistent@test.com",
            "password": "TestPass123",
        },
    )

    assert response.status_code == 401


@pytest.mark.asyncio
async def test_login_inactive_user(client: AsyncClient, inactive_user: User):
    """
    Inactive user cannot login
    """
    response = await client.post(
        URL_LOGIN,
        data = {
            "username": inactive_user.email,
            "password": "TestPass123",
        },
    )

    assert response.status_code == 401


@pytest.mark.asyncio
async def test_refresh_token_success(
    client: AsyncClient,
    refresh_token_pair: tuple[RefreshToken,
                              str],
):
    """
    Valid refresh token returns new access token
    """
    _, raw_token = refresh_token_pair

    response = await client.post(
        URL_REFRESH,
        cookies = {"refresh_token": raw_token},
    )

    assert response.status_code == 200
    data = response.json()
    assert "access_token" in data
    assert data["token_type"] == "bearer"


@pytest.mark.asyncio
async def test_refresh_token_missing_returns_401(client: AsyncClient):
    """
    Missing refresh token cookie returns 401, not 422
    """
    response = await client.post(URL_REFRESH)

    assert response.status_code == 401


@pytest.mark.asyncio
async def test_refresh_token_expired(
    client: AsyncClient,
    expired_refresh_token_pair: tuple[RefreshToken,
                                      str],
):
    """
    Expired refresh token returns 401
    """
    _, raw_token = expired_refresh_token_pair

    response = await client.post(
        URL_REFRESH,
        cookies = {"refresh_token": raw_token},
    )

    assert response.status_code == 401


@pytest.mark.asyncio
async def test_refresh_token_revoked(
    client: AsyncClient,
    revoked_refresh_token_pair: tuple[RefreshToken,
                                      str],
):
    """
    Revoked refresh token returns 401
    """
    _, raw_token = revoked_refresh_token_pair

    response = await client.post(
        URL_REFRESH,
        cookies = {"refresh_token": raw_token},
    )

    assert response.status_code == 401


@pytest.mark.asyncio
async def test_logout_success(
    client: AsyncClient,
    refresh_token_pair: tuple[RefreshToken,
                              str],
):
    """
    Logout revokes refresh token and clears cookie
    """
    _, raw_token = refresh_token_pair
    cookies = {"refresh_token": raw_token}

    response = await client.post(URL_LOGOUT, cookies = cookies)
    refresh = await client.post(URL_REFRESH, cookies = cookies)

    assert response.status_code == 204
    assert clears_the_cookie(response)
    assert refresh.status_code == 401


@pytest.mark.asyncio
async def test_logout_missing_token_returns_401(client: AsyncClient):
    """
    Logout without refresh token returns 401, not 422
    """
    response = await client.post(URL_LOGOUT)

    assert response.status_code == 401


@pytest.mark.asyncio
async def test_logout_all(
    client: AsyncClient,
    db_session: AsyncSession,
    test_user: User,
    auth_headers: dict[str,
                       str],
):
    """
    Logout all ends every session of the user at once, and nobody else's
    """
    colleague = await UserFactory.create(db_session)
    tokens = [
        (await RefreshTokenFactory.create(db_session,
                                          user))[1]
        for user in (test_user, test_user, colleague)
    ]

    response = await client.post(URL_LOGOUT_ALL, headers = auth_headers)
    me = await client.get(URL_ME, headers = auth_headers)
    refreshes = [
        await client.post(URL_REFRESH,
                          cookies = {"refresh_token": token}) for token in tokens
    ]

    assert response.status_code == 200
    assert response.json() == {"revoked_sessions": 2}
    assert clears_the_cookie(response)
    assert me.status_code == 401
    assert [refresh.status_code for refresh in refreshes] == [401, 401, 200]


@pytest.mark.asyncio
async def test_get_current_user(
    client: AsyncClient,
    test_user: User,
    auth_headers: dict[str,
                       str],
):
    """
    /me returns current authenticated user
    """
    response = await client.get(
        URL_ME,
        headers = auth_headers,
    )

    assert response.status_code == 200
    data = response.json()
    assert data["email"] == test_user.email
    assert data["id"] == str(test_user.id)


@pytest.mark.asyncio
async def test_get_current_user_unauthenticated(client: AsyncClient):
    """
    /me without auth returns 401
    """
    response = await client.get(URL_ME)

    assert response.status_code == 401


@pytest.mark.asyncio
async def test_change_password(
    client: AsyncClient,
    test_user: User,
    auth_headers: dict[str,
                       str],
):
    """
    Only the new password opens a session after the change
    """
    response = await client.post(
        URL_CHANGE_PASSWORD,
        headers = auth_headers,
        json = {
            "current_password": "TestPass123",
            "new_password": "NewTestPass456",
        },
    )
    logins = [
        await client.post(
            URL_LOGIN,
            data = {
                "username": test_user.email,
                "password": password
            },
        ) for password in ("TestPass123", "NewTestPass456")
    ]
    me = await client.get(URL_ME, headers = auth_headers)

    assert response.status_code == 204
    assert [login.status_code for login in logins] == [401, 200]
    assert me.status_code == 401


@pytest.mark.asyncio
async def test_change_password_wrong_current(
    client: AsyncClient,
    test_user: User,
    auth_headers: dict[str,
                       str],
):
    """
    A wrong current password is an input error

    A 401 means that the access token is no longer good, and clients react to it by
    refreshing the session
    """
    response = await client.post(
        URL_CHANGE_PASSWORD,
        headers = auth_headers,
        json = {
            "current_password": "WrongPassword123",
            "new_password": "NewTestPass456",
        },
    )

    assert response.status_code == 422
    assert response.json()["detail"] == "Current password is incorrect"
