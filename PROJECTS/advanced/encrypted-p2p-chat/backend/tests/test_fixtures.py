"""
©AngelaMos | 2026
test_fixtures.py

Tests that the stores of the tests behave like the real ones, test after test

Tests:
  A database session that ends does not undo what another has not committed yet
  A lock that one test had to wait for is free for the next one

Connects to:
  conftest.py - sessions and surreal, the fixtures under test
"""

import asyncio

import pytest
from sqlalchemy import update
from sqlalchemy.ext.asyncio import async_sessionmaker
from sqlmodel.ext.asyncio.session import AsyncSession

from app.core.surreal_manager import surreal_db
from app.models.User import User


async def test_a_session_that_ends_does_not_undo_the_work_of_another(
    sessions: async_sessionmaker[AsyncSession],
    test_user: User,
) -> None:
    async with sessions() as deactivating:
        await deactivating.exec(update(User).values(is_active = False))
        async with sessions() as looking:
            seen_by_others = await looking.get(User, test_user.id)
        await deactivating.commit()

    async with sessions() as later:
        after_the_commit = await later.get(User, test_user.id)

    assert (seen_by_others.is_active, after_the_commit.is_active) == (True, False)


@pytest.mark.parametrize("turn", ["first", "second"])
async def test_a_lock_that_was_waited_for_does_not_stop_the_next_test(
    surreal: None,
    turn: str,
) -> None:
    opened = await asyncio.gather(
        *(surreal_db.open_direct_room("alice",
                                      "bob") for _ in range(2))
    )

    assert sorted(is_new for _, is_new in opened) == [False, True]
