"""
©AngelaMos | 2026
test_session_auth.py

Tests for sessions that must not sign anybody in, and for their cookie

Tests:
  A session that has expired, or that was signed out
  A session token that somebody made up
  A session of an account that was deactivated
  Neither scripts nor other sites can use the cookie, and signing out removes it

Connects to:
  dependencies.py - current_user(), reached through /auth/me and /rooms, and
    issue_session(), which sets the cookie
  conftest.py - a signed-in user, and a Redis that a test can empty
"""

from http.cookies import SimpleCookie
from uuid import UUID

import pytest
from sqlmodel.ext.asyncio.session import AsyncSession

from app.config import SESSION_COOKIE_NAME, SESSION_TTL_SECONDS, settings
from app.models.User import User
from tests.authenticator import SoftAuthenticator
from tests.conftest import MemoryRedis


async def test_a_session_that_expired_no_longer_signs_you_in(
    browser,
    register,
    redis: MemoryRedis,
) -> None:
    async with browser() as alice:
        await register(alice, "alice")
        assert (await alice.get("/auth/me")).status_code == 200

        redis.values.clear()
        assert (await alice.get("/auth/me")).status_code == 401


async def test_a_copied_token_is_worthless_once_its_session_was_signed_out(
    browser,
    register,
) -> None:
    async with browser() as alice, browser() as thief:
        await register(alice, "alice")
        thief.cookies.set(SESSION_COOKIE_NAME, alice.cookies[SESSION_COOKIE_NAME])
        assert (await thief.get("/auth/me")).status_code == 200

        await alice.post("/auth/logout")

        assert (await thief.get("/auth/me")).status_code == 401


@pytest.mark.parametrize(
    ("environment",
     "needs_https"),
    [("production",
      True),
     ("development",
      False)],
)
async def test_neither_scripts_nor_other_sites_can_use_the_session_cookie(
    browser,
    register,
    monkeypatch: pytest.MonkeyPatch,
    environment: str,
    needs_https: bool,
) -> None:
    monkeypatch.setattr(settings, "ENV", environment)
    passkey = SoftAuthenticator(settings.RP_ORIGIN)
    async with browser() as client:
        await register(client, "alice", passkey)
        begun = await client.post("/auth/authenticate/begin", json = {})
        signed_in = await client.post(
            "/auth/authenticate/complete",
            json = {"credential": passkey.authenticate(begun.json())},
        )

    cookie = SimpleCookie(signed_in.headers["set-cookie"])[SESSION_COOKIE_NAME]
    assert cookie["httponly"] is True
    assert cookie["samesite"].lower() == "lax"
    assert bool(cookie["secure"]) is needs_https
    assert (cookie["path"], cookie["max-age"]) == ("/", str(SESSION_TTL_SECONDS))


async def test_signing_out_removes_the_cookie_from_the_browser(
    browser,
    register,
) -> None:
    async with browser() as alice:
        await register(alice, "alice")

        await alice.post("/auth/logout")

        assert SESSION_COOKIE_NAME not in alice.cookies


async def test_a_made_up_session_token_is_refused(browser) -> None:
    async with browser() as visitor:
        visitor.cookies.set(SESSION_COOKIE_NAME, "made-up")
        assert (await visitor.get("/auth/me")).status_code == 401


async def test_deactivating_an_account_ends_its_session(
    browser,
    register,
    db_session: AsyncSession,
) -> None:
    async with browser() as alice:
        registered = await register(alice, "alice")
        account = await db_session.get(User, UUID(registered["id"]))
        assert account is not None
        account.is_active = False
        await db_session.commit()

        assert (await alice.get("/auth/me")).status_code == 401
        assert (await alice.get("/rooms")).status_code == 401
