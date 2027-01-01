"""
©AngelaMos | 2026
test_roles.py

Test for an account whose role a newer version of the app has added

The newer version extends the enum type in the database, and this one still
runs next to it. On SQLite a role is plain text, and SQLAlchemy reads it with
another type than on PostgreSQL, so only this server shows what happens.

Connects to:
  enums.py - SafeEnum reads the role as unknown
  admin/routes.py, auth/routes.py - the routes that show the account
  conftest.py, postgres/conftest.py - UserFactory, app on PostgreSQL
"""

import pytest
from httpx import AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from config import UserRole
from conftest import UserFactory, bearer
from core.database import sessionmanager


URL_LOGIN = "/v1/auth/login"
URL_ME = "/v1/auth/me"
URL_ADMIN_STATS = "/v1/admin/stats"
URL_ADMIN_USERS = "/v1/admin/users"

PASSWORD = "ValidPass123"
LATER_ROLE = "auditor"


@pytest.mark.asyncio
async def test_account_with_a_role_of_a_newer_version_can_be_used_and_edited(
    client: AsyncClient,
    connection: AsyncConnection,
):
    """
    It is never an admin, and an edit of the name leaves the role for the newer version
    """
    async with sessionmanager.session() as session:
        admin = await UserFactory.create(session, role = UserRole.ADMIN)
        auditor = await UserFactory.create(session, password = PASSWORD)
    await connection.execute(text(f"ALTER TYPE userrole ADD VALUE '{LATER_ROLE}'"))
    await connection.execute(
        text("UPDATE users SET role = :role WHERE id = :id"),
        {
            "role": LATER_ROLE,
            "id": auditor.id
        },
    )

    login = await client.post(
        URL_LOGIN,
        data = {
            "username": auditor.email,
            "password": PASSWORD
        },
    )
    me = await client.get(URL_ME, headers = bearer(auditor))
    stats = await client.get(URL_ADMIN_STATS, headers = bearer(auditor))
    listed = await client.get(URL_ADMIN_USERS, headers = bearer(admin))
    renamed = await client.patch(
        f"{URL_ADMIN_USERS}/{auditor.id}",
        headers = bearer(admin),
        json = {"full_name": "Robert"},
    )
    stored = await connection.scalar(
        text("SELECT role::text FROM users WHERE id = :id"),
        {"id": auditor.id},
    )

    assert login.status_code == 200
    assert me.json()["role"] == "unknown"
    assert stats.status_code == 403
    assert {user["role"] for user in listed.json()["items"]} == {"admin", "unknown"}
    assert renamed.json()["full_name"] == "Robert"
    assert renamed.json()["role"] == "unknown"
    assert stored == LATER_ROLE
