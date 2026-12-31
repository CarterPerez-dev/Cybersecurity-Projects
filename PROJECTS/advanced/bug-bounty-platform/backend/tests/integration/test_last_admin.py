"""
©AngelaMos | 2026
test_last_admin.py

Tests that the platform always keeps an admin who can sign in

WAYS_OUT has the three ways to lose one: another role, a suspension and a
deletion. The admin tries each of them on their own account. Two admins who
demote each other at the same moment are in test_write_races.py, because
SQLite has no row locks.

Tests:
  The last active admin stays an admin, whichever way is tried
  With a second active admin all three ways work
  The last admin can be renamed, and can delete the other accounts

Connects to:
  admin/routes.py - the routes under test
  conftest.py - UserFactory, and an admin who is signed in
"""

from typing import Any

import pytest
from httpx import AsyncClient, Response
from sqlalchemy.ext.asyncio import AsyncSession

from config import UserRole
from conftest import UserFactory
from user.User import User


URL_ADMIN_USERS = "/v1/admin/users"

WAYS_OUT: list[tuple[str,
                     dict[str,
                          Any] | None]] = [
                              ("PATCH",
                               {
                                   "role": "user"
                               }),
                              ("PATCH",
                               {
                                   "is_active": False
                               }),
                              ("DELETE",
                               None),
                          ]


@pytest.fixture
async def inactive_admin(db_session: AsyncSession) -> User:
    """
    Admin who cannot sign in
    """
    return await UserFactory.create(
        db_session,
        role = UserRole.ADMIN,
        is_active = False,
    )


async def send(
    client: AsyncClient,
    headers: dict[str,
                  str],
    user: User,
    method: str,
    change: dict[str,
                 Any] | None,
) -> Response:
    """
    Change or delete an account through the admin panel
    """
    return await client.request(
        method,
        f"{URL_ADMIN_USERS}/{user.id}",
        headers = headers,
        json = change,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(("method", "change"), WAYS_OUT)
async def test_last_admin_cannot_be_removed(
    client: AsyncClient,
    db_session: AsyncSession,
    admin_user: User,
    admin_auth_headers: dict[str,
                             str],
    inactive_admin: User,
    method: str,
    change: dict[str,
                 Any] | None,
):
    """
    Nobody could appoint a new admin afterwards, and one who cannot sign in is no help
    """
    response = await send(client, admin_auth_headers, admin_user, method, change)

    assert response.status_code == 409
    await db_session.refresh(admin_user)
    assert admin_user.role == UserRole.ADMIN
    assert admin_user.is_active


@pytest.mark.asyncio
@pytest.mark.parametrize(("method", "change"), WAYS_OUT)
async def test_admin_can_leave_when_another_one_stays(
    client: AsyncClient,
    db_session: AsyncSession,
    admin_user: User,
    admin_auth_headers: dict[str,
                             str],
    method: str,
    change: dict[str,
                 Any] | None,
):
    """
    The rule is about the last admin and not about the own account
    """
    await UserFactory.create(db_session, role = UserRole.ADMIN)

    response = await send(client, admin_auth_headers, admin_user, method, change)

    assert response.is_success


@pytest.mark.asyncio
async def test_last_admin_can_change_everything_else(
    client: AsyncClient,
    admin_user: User,
    admin_auth_headers: dict[str,
                             str],
    inactive_admin: User,
    test_user: User,
):
    """
    The edit dialog sends the role and the status along with a new name
    """
    renamed = await send(
        client,
        admin_auth_headers,
        admin_user,
        "PATCH",
        {
            "full_name": "Root",
            "role": "admin",
            "is_active": True
        },
    )
    others = [
        await send(client,
                   admin_auth_headers,
                   user,
                   "DELETE",
                   None) for user in (inactive_admin, test_user)
    ]

    assert renamed.status_code == 200
    assert [response.status_code for response in others] == [204, 204]
