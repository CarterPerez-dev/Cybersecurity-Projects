"""
©AngelaMos | 2026
test_access.py

Tests for who may use each route

REFUSED names every route, with the readers it refuses and the status they
get. It is compared with the routes of the app, so a new route fails a test
until somebody has decided who may use it. All readers send the same valid
request, about a program of the owner and a report of the researcher. Those
who are refused go first, because the others may delete what it is about.

Tests:
  Every route is in the list, and refuses the readers named there, no others
  Nobody can tell a hidden program, report or account from a missing one

Connects to:
  routes.py of each module, health_routes.py, factory.py - the routes
  conftest.py - client, the factories and bearer
"""

from typing import Any
from uuid import uuid4

import pytest
from fastapi import FastAPI
from fastapi.routing import iter_route_contexts
from httpx import AsyncClient, Response
from sqlalchemy.ext.asyncio import AsyncSession

from config import ProgramStatus, ProgramVisibility, UserRole
from conftest import (
    ProgramFactory,
    RefreshTokenFactory,
    ReportFactory,
    UserFactory,
    bearer,
)
from program.Asset import Asset
from user.User import User


Ids = dict[str, str]
Accounts = dict[str, User]
Sessions = dict[str, dict[str, str]]
Refusals = dict[str, dict[str, int]]
Bodies = dict[str, Any]

PASSWORD = "TestPass123"

READERS = ("visitor", "suspended", "stranger", "researcher", "owner", "admin")

NOBODY: dict[str, int] = {}
SIGNED_OUT = {"visitor": 401, "suspended": 401}
ALL_BUT_ADMINS = {
    **SIGNED_OUT,
    "stranger": 403,
    "researcher": 403,
    "owner": 403,
}
ALL_BUT_THE_OWNER = {
    **SIGNED_OUT,
    "stranger": 403,
    "researcher": 403,
    "admin": 403,
}
ALL_BUT_THE_TWO_SIDES = {
    **SIGNED_OUT,
    "stranger": 404,
    "admin": 404,
}

REFUSED: Refusals = {
    "GET /": NOBODY,
    "GET /openapi.json": NOBODY,
    "GET /docs": NOBODY,
    "GET /docs/oauth2-redirect": NOBODY,
    "GET /redoc": NOBODY,
    "GET /health": NOBODY,
    "GET /health/detailed": NOBODY,
    "POST /v1/auth/login": NOBODY,
    "POST /v1/auth/refresh": SIGNED_OUT,
    "POST /v1/auth/logout": {
        "visitor": 401
    },
    "POST /v1/auth/logout-all": SIGNED_OUT,
    "GET /v1/auth/me": SIGNED_OUT,
    "POST /v1/auth/change-password": SIGNED_OUT,
    "POST /v1/users": NOBODY,
    "PATCH /v1/users/me": SIGNED_OUT,
    "GET /v1/users/{user_id}": {
        **SIGNED_OUT,
        "stranger": 404,
        "researcher": 404,
    },
    "GET /v1/programs": NOBODY,
    "POST /v1/programs": SIGNED_OUT,
    "GET /v1/programs/mine": SIGNED_OUT,
    "GET /v1/programs/{slug}": NOBODY,
    "PATCH /v1/programs/{program_id}": ALL_BUT_THE_OWNER,
    "DELETE /v1/programs/{program_id}": ALL_BUT_THE_OWNER,
    "GET /v1/programs/{program_id}/assets": NOBODY,
    "POST /v1/programs/{program_id}/assets": ALL_BUT_THE_OWNER,
    "PATCH /v1/programs/{program_id}/assets/{asset_id}": ALL_BUT_THE_OWNER,
    "DELETE /v1/programs/{program_id}/assets/{asset_id}": ALL_BUT_THE_OWNER,
    "GET /v1/programs/{program_id}/rewards": NOBODY,
    "PUT /v1/programs/{program_id}/rewards": ALL_BUT_THE_OWNER,
    "GET /v1/reports": SIGNED_OUT,
    "POST /v1/reports": {
        **SIGNED_OUT,
        "owner": 422,
    },
    "GET /v1/reports/inbox": SIGNED_OUT,
    "GET /v1/reports/stats": SIGNED_OUT,
    "GET /v1/reports/program/{program_id}": ALL_BUT_THE_OWNER,
    "GET /v1/reports/{report_id}": ALL_BUT_THE_TWO_SIDES,
    "PATCH /v1/reports/{report_id}": {
        **ALL_BUT_THE_TWO_SIDES,
        "owner": 403,
    },
    "PATCH /v1/reports/{report_id}/triage": {
        **ALL_BUT_THE_TWO_SIDES,
        "researcher": 403,
    },
    "GET /v1/reports/{report_id}/comments": ALL_BUT_THE_TWO_SIDES,
    "POST /v1/reports/{report_id}/comments": ALL_BUT_THE_TWO_SIDES,
    "GET /v1/admin/stats": ALL_BUT_ADMINS,
    "GET /v1/admin/programs": ALL_BUT_ADMINS,
    "PATCH /v1/admin/programs/{program_id}": ALL_BUT_ADMINS,
    "DELETE /v1/admin/programs/{program_id}": ALL_BUT_ADMINS,
    "GET /v1/admin/reports": ALL_BUT_ADMINS,
    "PATCH /v1/admin/reports/{report_id}": ALL_BUT_ADMINS,
    "GET /v1/admin/users": ALL_BUT_ADMINS,
    "POST /v1/admin/users": ALL_BUT_ADMINS,
    "GET /v1/admin/users/{user_id}": ALL_BUT_ADMINS,
    "PATCH /v1/admin/users/{user_id}": ALL_BUT_ADMINS,
    "DELETE /v1/admin/users/{user_id}": ALL_BUT_ADMINS,
}

NEW_ACCOUNT = {"email": "{unique}@example.com", "password": PASSWORD}

BODIES: Bodies = {
    "POST /v1/auth/change-password": {
        "current_password": PASSWORD,
        "new_password": "NewTestPass456",
    },
    "POST /v1/users": NEW_ACCOUNT,
    "PATCH /v1/users/me": {
        "full_name": "Ann"
    },
    "POST /v1/programs": {
        "name": "Acme",
        "slug": "{unique}",
    },
    "PATCH /v1/programs/{program_id}": {
        "name": "Acme"
    },
    "POST /v1/programs/{program_id}/assets": {
        "identifier": "acme.example"
    },
    "PATCH /v1/programs/{program_id}/assets/{asset_id}": {
        "in_scope": False
    },
    "PUT /v1/programs/{program_id}/rewards": [],
    "POST /v1/reports": {
        "program_id": "{program_id}",
        "title": "Stored XSS",
        "description": "The comment field is not escaped",
    },
    "PATCH /v1/reports/{report_id}": {
        "title": "Stored XSS"
    },
    "PATCH /v1/reports/{report_id}/triage": {
        "bounty_amount": 1
    },
    "POST /v1/reports/{report_id}/comments": {
        "content": "Which browser?"
    },
    "PATCH /v1/admin/programs/{program_id}": {
        "name": "Acme"
    },
    "PATCH /v1/admin/reports/{report_id}": {
        "bounty_amount": 1
    },
    "POST /v1/admin/users": NEW_ACCOUNT,
    "PATCH /v1/admin/users/{user_id}": {
        "full_name": "Ann"
    },
}

NAMES_SOMETHING = [
    route for route in REFUSED
    if ("{" in route or route == "POST /v1/reports") and "/admin/" not in route
]

HIDDEN = [
    {
        "status": ProgramStatus.DRAFT
    },
    {
        "visibility": ProgramVisibility.INVITE_ONLY
    },
]


def fill_in(body: Any, ids: Ids) -> Any:
    """
    Put the IDs, and a name that nobody has yet, into the texts of a request body
    """
    if isinstance(body, dict):
        return {name: fill_in(value, ids) for name, value in body.items()}
    if isinstance(body, str):
        return body.format(unique = uuid4().hex, **ids)
    return body


async def send(
    client: AsyncClient,
    route: str,
    headers: dict[str,
                  str],
    ids: Ids,
) -> Response:
    """
    Send the valid request for a route
    """
    method, path = route.split(" ")
    client.cookies.clear()

    if route == "POST /v1/auth/login":
        credentials = {"username": ids["email"], "password": PASSWORD}
        return await client.post(path, headers = headers, data = credentials)
    return await client.request(
        method,
        path.format(**ids),
        headers = headers,
        json = fill_in(BODIES.get(route),
                       ids),
    )


async def store_program(
    session: AsyncSession,
    accounts: Accounts,
    **fields: Any,
) -> Ids:
    """
    Store a program with an asset and a report, and return what a request can name
    """
    program = await ProgramFactory.create(session, accounts["owner"], **fields)
    report = await ReportFactory.create(session, program, accounts["researcher"])
    asset = Asset(program_id = program.id, identifier = "acme.example")
    session.add(asset)
    await session.flush()
    return {
        "program_id": str(program.id),
        "asset_id": str(asset.id),
        "report_id": str(report.id),
        "user_id": str(accounts["owner"].id),
        "email": accounts["owner"].email,
        "slug": program.slug,
    }


@pytest.fixture
async def accounts(db_session: AsyncSession) -> Accounts:
    """
    One account for every reader but the visitor
    """
    stored = {}
    for reader in READERS[1 :]:
        stored[reader] = await UserFactory.create(
            db_session,
            role = UserRole.ADMIN if reader == "admin" else UserRole.USER,
            is_active = reader != "suspended",
        )
    return stored


@pytest.fixture
async def sessions(db_session: AsyncSession, accounts: Accounts) -> Sessions:
    """
    Headers of a browser in which each reader has signed in, none for the visitor
    """
    headers: Sessions = {"visitor": {}}
    for reader, account in accounts.items():
        _, token = await RefreshTokenFactory.create(db_session, account)
        headers[reader] = {**bearer(account), "Cookie": f"refresh_token={token}"}
    return headers


def test_every_route_has_been_decided_on(app: FastAPI):
    """
    A route that is not in the list may be open to anybody
    """
    routes = {
        f"{method} {route.path}"
        for route in iter_route_contexts(app.routes)
        for method in set(route.methods or {"ANY"}) - {"HEAD"}
    }

    assert routes == REFUSED.keys()


@pytest.mark.asyncio
@pytest.mark.parametrize("route", REFUSED)
async def test_route_refuses_exactly_the_readers_it_should(
    client: AsyncClient,
    db_session: AsyncSession,
    accounts: Accounts,
    sessions: Sessions,
    route: str,
):
    """
    Everybody else is let in, and a 401 is only for those who have to sign in first
    """
    ids = await store_program(db_session, accounts)
    refused_first = sorted(READERS, key = lambda reader: reader not in REFUSED[route])

    refused = {}
    for reader in refused_first:
        response = await send(client, route, sessions[reader], ids)
        if response.is_error:
            refused[reader] = response.status_code

    assert refused == REFUSED[route]


@pytest.mark.asyncio
@pytest.mark.parametrize("hidden", HIDDEN, ids = ["draft", "invite only"])
@pytest.mark.parametrize("reader", ["visitor", "suspended", "stranger"])
@pytest.mark.parametrize("route", NAMES_SOMETHING)
async def test_hidden_and_missing_get_the_same_answer(
    client: AsyncClient,
    db_session: AsyncSession,
    accounts: Accounts,
    sessions: Sessions,
    route: str,
    reader: str,
    hidden: dict[str,
                 Any],
):
    """
    A refusal that names a reason would confirm that there is something to find
    """
    stored = await store_program(db_session, accounts, **hidden)
    missing = {name: str(uuid4()) for name in stored}

    answers = []
    for ids in (stored, missing):
        response = await send(client, route, sessions[reader], ids)
        text = response.text
        for name, value in ids.items():
            text = text.replace(value, name)
        answers.append((response.status_code, text))

    assert answers[0] == answers[1]
    assert answers[0][0] >= 400
