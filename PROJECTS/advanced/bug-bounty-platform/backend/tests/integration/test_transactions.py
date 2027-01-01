"""
©AngelaMos | 2026
test_transactions.py

Tests that no request is confirmed before its data is stored

failing_commit lets every commit fail, and the client then has to get a
500. That works because DBSession has the scope "function". With the
default scope of FastAPI the commit would come after the response.

Tests:
  A sign-up is not answered with a 201 if its commit fails
  The edit of an admin is not confirmed either

Connects to:
  user/routes.py, admin/routes.py - one route of each
  core/dependencies.py - DBSession, which both routes use
  conftest.py - app and ProgramFactory
"""

from collections.abc import AsyncIterator, Iterator

import pytest
from fastapi import FastAPI
from httpx import (
    ASGITransport,
    AsyncClient,
)
from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from conftest import ProgramFactory
from user.User import User


URL_USERS = "/v1/users"
URL_ADMIN_PROGRAMS = "/v1/admin/programs"


@pytest.fixture
def failing_commit() -> Iterator[None]:
    """
    Database that goes away at the end of every request
    """
    def fail(_: Session) -> None:
        raise ConnectionError("the connection to the database is gone")

    event.listen(Session, "before_commit", fail)
    yield
    event.remove(Session, "before_commit", fail)


@pytest.fixture
async def strict_client(app: FastAPI) -> AsyncIterator[AsyncClient]:
    """
    Client that gets the 500 a server would send, not the exception behind it
    """
    async with AsyncClient(
            transport = ASGITransport(app = app,
                                      raise_app_exceptions = False),
            base_url = "http://test",
    ) as ac:
        yield ac


@pytest.mark.asyncio
async def test_sign_up_is_not_confirmed_before_it_is_stored(
    strict_client: AsyncClient,
    failing_commit: None,
):
    """
    A client that was told 201 can rely on the account being there
    """
    response = await strict_client.post(
        URL_USERS,
        json = {
            "email": "lost@example.com",
            "password": "ValidPass123",
        },
    )

    assert response.status_code == 500


@pytest.mark.asyncio
async def test_admin_edit_is_not_confirmed_before_it_is_stored(
    strict_client: AsyncClient,
    db_session: AsyncSession,
    test_user: User,
    admin_auth_headers: dict[str,
                             str],
    failing_commit: None,
):
    """
    Admin requests use the same session handling as all others
    """
    program = await ProgramFactory.create(db_session, test_user)

    response = await strict_client.patch(
        f"{URL_ADMIN_PROGRAMS}/{program.id}",
        headers = admin_auth_headers,
        json = {"status": "closed"},
    )

    assert response.status_code == 500
