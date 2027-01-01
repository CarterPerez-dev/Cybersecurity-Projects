"""
©AngelaMos | 2026
test_rate_limit.py

Tests for the request limits, and for whose requests count together

Without REDIS_URL the limiter counts in memory, and the app fixture resets
it before each test. Most tests send one request more than a limit allows.

Tests:
  Login and sign-up count by address, whatever token is sent
  A password change counts by account, whatever the address is
  Other routes have the default limit, counted for each route and client
  Requests go on, and are still limited, while Redis does not answer

Connects to:
  rate_limit.py - limiter, which gets a silent Redis for one test
  auth/routes.py, user/routes.py - the routes with a stricter limit
  conftest.py - client and proxied_client
"""

import secrets
import socket
import threading
import time
from uuid import uuid4
from collections.abc import Iterator

import jwt
import pytest
from httpx import AsyncClient
from limits.storage import storage_from_string
from limits.strategies import FixedWindowRateLimiter
from sqlalchemy.ext.asyncio import AsyncSession

from config import settings
from conftest import UserFactory, bearer
from core.rate_limit import limiter
from core.security import create_access_token, decode_access_token
from user.User import User


URL_LOGIN = "/v1/auth/login"
URL_REFRESH = "/v1/auth/refresh"
URL_CHANGE_PASSWORD = "/v1/auth/change-password"
URL_USERS = "/v1/users"
URL_PROGRAMS = "/v1/programs"
URL_REPORTS = "/v1/reports"
URL_HEALTH = "/health"

DEFAULT_LIMIT = int(settings.RATE_LIMIT_DEFAULT.split("/")[0])
LOGIN_LIMIT = int(settings.RATE_LIMIT_AUTH.split("/")[0])

SILENCE_SECONDS = 5

ATTACKER = {"X-Forwarded-For": "198.51.100.66"}
VISITOR = {"X-Forwarded-For": "203.0.113.9"}


async def guess(client: AsyncClient, user: User, headers: dict[str, str]) -> int:
    """
    Try one wrong password and return the status code
    """
    response = await client.post(
        URL_LOGIN,
        headers = headers,
        data = {
            "username": user.email,
            "password": "WrongPassword123",
        },
    )
    return response.status_code


def forged_token() -> dict[str, str]:
    """
    Authorization header naming a random user, wrong in nothing but the signature
    """
    claims = decode_access_token(create_access_token(uuid4(), 0))
    token = jwt.encode(
        claims,
        secrets.token_hex(32),
        algorithm = settings.JWT_ALGORITHM,
    )
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def silent_redis(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """
    Redis that accepts connections and says nothing until it hangs up

    The limiter gets it with the options it was created with
    """
    server = socket.create_server(("127.0.0.1", 0))
    storage = storage_from_string(
        f"redis://127.0.0.1:{server.getsockname()[1]}",
        **vars(limiter)["_storage_options"],
    )
    monkeypatch.setattr(limiter, "_storage", storage)
    monkeypatch.setattr(limiter, "_limiter", FixedWindowRateLimiter(storage))
    monkeypatch.setattr(limiter, "_storage_dead", False)

    hang_up = threading.Timer(SILENCE_SECONDS, server.close)
    hang_up.start()
    yield
    hang_up.cancel()
    server.close()


@pytest.mark.asyncio
async def test_login_limit_ignores_unverified_tokens(
    client: AsyncClient,
    test_user: User,
):
    """
    A made up user ID does not buy a fresh allowance
    """
    codes = [
        await guess(client,
                    test_user,
                    forged_token()) for _ in range(LOGIN_LIMIT + 1)
    ]

    assert codes == [401] * LOGIN_LIMIT + [429]


@pytest.mark.asyncio
async def test_login_limit_is_shared_by_accounts_at_one_address(
    client: AsyncClient,
    db_session: AsyncSession,
    test_user: User,
):
    """
    Signing in to more accounts does not buy more guesses
    """
    accounts = [test_user, await UserFactory.create(db_session)]
    codes = [
        await guess(client,
                    test_user,
                    bearer(accounts[attempt % 2]))
        for attempt in range(LOGIN_LIMIT + 1)
    ]

    assert codes == [401] * LOGIN_LIMIT + [429]


@pytest.mark.asyncio
async def test_login_limit_is_separate_for_each_visitor_behind_nginx(
    proxied_client: AsyncClient,
    test_user: User,
):
    """
    One visitor using up the allowance does not lock out another
    """
    for _ in range(LOGIN_LIMIT):
        await guess(proxied_client, test_user, ATTACKER)

    assert await guess(proxied_client, test_user, ATTACKER) == 429
    assert await guess(proxied_client, test_user, VISITOR) == 401


@pytest.mark.asyncio
async def test_sign_up_limit_is_shared_by_accounts_at_one_address(
    client: AsyncClient,
    db_session: AsyncSession,
    test_user: User,
):
    """
    Accounts created earlier do not help to create more of them
    """
    accounts = [test_user, await UserFactory.create(db_session)]
    codes = []
    for attempt in range(LOGIN_LIMIT + 1):
        response = await client.post(
            URL_USERS,
            headers = bearer(accounts[attempt % 2]),
            json = {
                "email": test_user.email,
                "password": "ValidPass123",
            },
        )
        codes.append(response.status_code)

    assert codes == [409] * LOGIN_LIMIT + [429]


@pytest.mark.asyncio
async def test_password_change_limit_follows_the_account(
    proxied_client: AsyncClient,
    test_user: User,
    auth_headers: dict[str,
                       str],
):
    """
    A stolen access token gives few guesses at the password, from any address
    """
    codes = []
    for attempt in range(LOGIN_LIMIT + 1):
        response = await proxied_client.post(
            URL_CHANGE_PASSWORD,
            headers = {
                **auth_headers,
                **(ATTACKER if attempt % 2 else VISITOR)
            },
            json = {
                "current_password": "WrongPassword123",
                "new_password": "NewTestPass456",
            },
        )
        codes.append(response.status_code)

    assert 429 not in codes[: LOGIN_LIMIT]
    assert codes[-1] == 429


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("method",
     "url",
     "answer"),
    [
        ("GET",
         URL_HEALTH,
         200),
        ("GET",
         URL_PROGRAMS,
         200),
        ("GET",
         URL_REPORTS,
         401),
        ("POST",
         URL_REFRESH,
         401),
    ],
)
async def test_default_limit_covers_routes_without_their_own(
    client: AsyncClient,
    method: str,
    url: str,
    answer: int,
):
    """
    Every other route has the default limit, whatever it answers
    """
    codes = [
        (await client.request(method,
                              url)).status_code for _ in range(DEFAULT_LIMIT + 1)
    ]

    assert codes == [answer] * DEFAULT_LIMIT + [429]


@pytest.mark.asyncio
async def test_default_limit_ignores_unverified_tokens(client: AsyncClient):
    """
    Requests that each name another made up user are counted for their address
    """
    codes = [
        (await client.get(URL_PROGRAMS,
                          headers = forged_token())).status_code
        for _ in range(DEFAULT_LIMIT + 1)
    ]

    assert codes == [200] * DEFAULT_LIMIT + [429]


@pytest.mark.asyncio
async def test_default_limit_counts_all_urls_of_a_route_together(client: AsyncClient):
    """
    Guessing a different slug every time does not buy a fresh allowance
    """
    codes = [
        (await client.get(f"{URL_PROGRAMS}/guess-{attempt}")).status_code
        for attempt in range(DEFAULT_LIMIT + 1)
    ]

    assert codes == [401] * DEFAULT_LIMIT + [429]


@pytest.mark.asyncio
async def test_default_limit_is_separate_for_each_user_and_route(
    client: AsyncClient,
    db_session: AsyncSession,
    auth_headers: dict[str,
                       str],
):
    """
    One busy account at an address does not slow down the others there
    """
    colleague = await UserFactory.create(db_session)
    for _ in range(DEFAULT_LIMIT):
        await client.get(URL_REPORTS, headers = auth_headers)

    exhausted = await client.get(URL_REPORTS, headers = auth_headers)
    other_user = await client.get(URL_REPORTS, headers = bearer(colleague))
    other_route = await client.get(URL_PROGRAMS, headers = auth_headers)

    assert exhausted.status_code == 429
    assert other_user.status_code == 200
    assert other_route.status_code == 200


@pytest.mark.asyncio
async def test_responses_say_how_many_requests_are_left(client: AsyncClient):
    """
    Clients can slow down before they are refused
    """
    response = await client.get(URL_PROGRAMS)

    assert response.headers["X-RateLimit-Limit"] == str(DEFAULT_LIMIT)
    assert response.headers["X-RateLimit-Remaining"] == str(DEFAULT_LIMIT - 1)


@pytest.mark.asyncio
async def test_requests_go_on_while_redis_does_not_answer(
    client: AsyncClient,
    silent_redis: None,
):
    """
    The API does not wait for Redis, and the limits are kept in memory meanwhile
    """
    started = time.monotonic()
    codes = [(await client.get(URL_PROGRAMS)).status_code]
    waited = time.monotonic() - started

    codes += [
        (await client.get(URL_PROGRAMS)).status_code for _ in range(DEFAULT_LIMIT)
    ]

    assert waited < SILENCE_SECONDS
    assert codes == [200] * DEFAULT_LIMIT + [429]
