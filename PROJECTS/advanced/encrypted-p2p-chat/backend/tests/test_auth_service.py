"""
©AngelaMos | 2026
test_auth_service.py

Tests for creating and finding users with AuthService

Tests:
  A new user is active and not verified
  A username that is taken is refused
  A user is found by name and by id

Connects to:
  auth_service.py - the service under test
  conftest.py - db_session and test_user
"""

import secrets

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.User import User
from app.services.auth_service import auth_service
from app.core.exceptions import UserExistsError


async def test_a_new_user_starts_active_and_unverified(
    db_session: AsyncSession,
) -> None:
    user = await auth_service.create_user(
        session = db_session,
        username = "newuser",
        display_name = "New User",
        webauthn_user_handle = secrets.token_bytes(64),
    )

    assert user.id is not None
    assert (user.is_active, user.is_verified) == (True, False)


async def test_a_taken_username_is_refused(
    db_session: AsyncSession,
    test_user: User,
) -> None:
    with pytest.raises(UserExistsError, match = "already exists"):
        await auth_service.create_user(
            session = db_session,
            username = test_user.username,
            display_name = "Duplicate",
            webauthn_user_handle = secrets.token_bytes(64),
        )


async def test_users_are_found_by_name_and_by_id(
    db_session: AsyncSession,
    test_user: User,
) -> None:
    by_name = await auth_service.get_user_by_username(db_session, test_user.username)
    by_id = await auth_service.get_user_by_id(db_session, test_user.id)

    assert by_name is not None
    assert by_id is not None
    assert by_name.id == by_id.id == test_user.id
    assert await auth_service.get_user_by_username(db_session, "nobody") is None
