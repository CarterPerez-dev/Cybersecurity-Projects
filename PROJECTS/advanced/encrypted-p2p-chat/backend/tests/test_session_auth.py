"""
©AngelaMos | 2026
test_session_auth.py

Tests for sessions that must not sign anybody in

Tests:
  A session that has expired
  A session token that somebody made up
  A session of an account that was deactivated

Connects to:
  dependencies.py - current_user(), reached through /auth/me and /rooms
  conftest.py - a signed-in user, and a Redis that a test can empty
"""

from uuid import UUID

from sqlmodel.ext.asyncio.session import AsyncSession

from app.config import SESSION_COOKIE_NAME
from app.models.User import User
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
