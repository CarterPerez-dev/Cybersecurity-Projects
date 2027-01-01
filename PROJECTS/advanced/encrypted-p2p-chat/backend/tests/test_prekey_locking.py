"""
©AngelaMos | 2026
test_prekey_locking.py

Tests for the row locks of the prekey service on a real PostgreSQL

SQLite has no row locks, so these tests are skipped unless TEST_POSTGRES_URL
names a server.

Tests:
  20 senders who ask at the same moment get 20 different one-time prekeys
  20 uploads for one user at the same moment all succeed, and none of their
    one-time prekeys is lost

Connects to:
  prekey_service.py - the service under test
  justfile - test-databases runs them on the database of the dev stack
"""

import asyncio
import os
import secrets
from collections.abc import AsyncGenerator

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlmodel import SQLModel
from sqlmodel.ext.asyncio.session import AsyncSession

from app.models.User import User
from app.services.prekey_service import prekey_service


POSTGRES_URL = os.environ.get("TEST_POSTGRES_URL", "")
WORKERS = 20

pytestmark = pytest.mark.skipif(
    not POSTGRES_URL,
    reason = "row locks need a server, set TEST_POSTGRES_URL to run these",
)


@pytest_asyncio.fixture
async def postgres() -> AsyncGenerator[async_sessionmaker[AsyncSession]]:
    """
    Sessions on the server that TEST_POSTGRES_URL names
    """
    engine = create_async_engine(POSTGRES_URL, pool_size = WORKERS)
    async with engine.begin() as connection:
        await connection.run_sync(SQLModel.metadata.create_all)
    yield async_sessionmaker(
        bind = engine,
        class_ = AsyncSession,
        expire_on_commit = False,
    )
    await engine.dispose()


@pytest_asyncio.fixture
async def user(postgres: async_sessionmaker[AsyncSession]) -> User:
    """
    A new user on that server, under a random name
    """
    async with postgres() as session:
        user = User(
            username = secrets.token_hex(8),
            display_name = "Test",
            webauthn_user_handle = secrets.token_bytes(64),
        )
        session.add(user)
        await session.commit()
        return user


async def _publish(
    postgres: async_sessionmaker[AsyncSession],
    user: User,
    signed: str,
    one_time: list[str],
) -> None:
    """
    Upload keys for a user in a session of its own
    """
    async with postgres() as session:
        await prekey_service.store_client_keys(
            session,
            user.id,
            "ik",
            "ik-ed",
            signed,
            "sig",
            one_time,
        )


async def test_simultaneous_senders_never_share_a_one_time_prekey(
    postgres: async_sessionmaker[AsyncSession],
    user: User,
) -> None:
    await _publish(postgres, user, "spk", [f"opk{n}" for n in range(WORKERS)])

    async def fetch() -> str | None:
        async with postgres() as session:
            bundle = await prekey_service.get_prekey_bundle(session, user.id)
            return bundle.one_time_prekey

    spent = await asyncio.gather(*(fetch() for _ in range(WORKERS)))

    assert None not in spent
    assert len(set(spent)) == WORKERS


async def test_simultaneous_uploads_leave_one_active_signed_prekey(
    postgres: async_sessionmaker[AsyncSession],
    user: User,
) -> None:
    await asyncio.gather(
        *(_publish(postgres,
                   user,
                   f"spk{n}",
                   [f"opk{n}"]) for n in range(WORKERS))
    )

    async with postgres() as session:
        published = await prekey_service.get_published_keys(session, user.id)
        bundle = await prekey_service.get_prekey_bundle(session, user.id)

    assert published.one_time_prekeys_left == WORKERS
    assert bundle.signed_prekey == published.signed_prekey
