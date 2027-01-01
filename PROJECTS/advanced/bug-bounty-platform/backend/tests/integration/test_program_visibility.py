"""
©AngelaMos | 2026
test_program_visibility.py

Tests for who can see a program and report to it

Drafts and invite only programs are hidden, and Program.is_visible_to
decides that. A hidden program has to look like a missing one, so the same
requests are also sent for a slug and IDs that do not exist.

Tests:
  Strangers get a 404 for a hidden program, and cannot report to it
  Anonymous visitors get the same 401 for hidden and missing programs
  The owner and admins see a hidden program
  Whoever has the link can open the others, also when they are closed

Connects to:
  program/routes.py, report/routes.py - the routes under test
  conftest.py - ProgramFactory, UserFactory and bearer
"""

from uuid import uuid4

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from config import ProgramStatus, ProgramVisibility
from conftest import ProgramFactory, UserFactory, bearer
from program.Program import Program
from user.User import User


URL_PROGRAMS = "/v1/programs"
URL_REPORTS = "/v1/reports"

SLUG = "secret"
RULES = "Only test the staging environment"

HIDDEN = [
    (ProgramStatus.DRAFT,
     ProgramVisibility.PUBLIC),
    (ProgramStatus.DRAFT,
     ProgramVisibility.PRIVATE),
    (ProgramStatus.ACTIVE,
     ProgramVisibility.INVITE_ONLY),
]

VISIBLE = [
    (ProgramStatus.ACTIVE,
     ProgramVisibility.PUBLIC),
    (ProgramStatus.ACTIVE,
     ProgramVisibility.PRIVATE),
    (ProgramStatus.PAUSED,
     ProgramVisibility.PUBLIC),
    (ProgramStatus.CLOSED,
     ProgramVisibility.PRIVATE),
]


def read_urls(program: Program) -> list[str]:
    """
    Every public route that returns part of a program
    """
    return [
        f"{URL_PROGRAMS}/{program.slug}",
        f"{URL_PROGRAMS}/{program.id}/assets",
        f"{URL_PROGRAMS}/{program.id}/rewards",
    ]


def missing_urls() -> list[str]:
    """
    The same routes for a program that does not exist
    """
    return [
        f"{URL_PROGRAMS}/no-such-program",
        f"{URL_PROGRAMS}/{uuid4()}/assets",
        f"{URL_PROGRAMS}/{uuid4()}/rewards",
    ]


@pytest.fixture
async def owner(db_session: AsyncSession) -> User:
    """
    User who owns the program under test
    """
    return await UserFactory.create(db_session)


@pytest.mark.asyncio
@pytest.mark.parametrize(("status", "visibility"), HIDDEN)
async def test_hidden_program_is_not_found_by_other_users(
    client: AsyncClient,
    db_session: AsyncSession,
    owner: User,
    auth_headers: dict[str,
                       str],
    status: ProgramStatus,
    visibility: ProgramVisibility,
):
    """
    A signed in stranger cannot tell a hidden program from a missing one
    """
    program = await ProgramFactory.create(
        db_session,
        owner,
        slug = SLUG,
        rules = RULES,
        status = status,
        visibility = visibility,
    )

    for url in read_urls(program) + missing_urls():
        response = await client.get(url, headers = auth_headers)
        assert response.status_code == 404
        assert RULES not in response.text


@pytest.mark.asyncio
@pytest.mark.parametrize(("status", "visibility"), HIDDEN)
async def test_hidden_program_asks_anonymous_callers_to_sign_in(
    client: AsyncClient,
    db_session: AsyncSession,
    owner: User,
    status: ProgramStatus,
    visibility: ProgramVisibility,
):
    """
    Hidden and missing programs give anonymous callers the same 401

    The frontend refreshes its access token on a 401 only, so a 404 would show
    owners who reload the page that their own draft does not exist
    """
    program = await ProgramFactory.create(
        db_session,
        owner,
        slug = SLUG,
        rules = RULES,
        status = status,
        visibility = visibility,
    )

    answers = [await client.get(url) for url in read_urls(program) + missing_urls()]

    assert {answer.status_code for answer in answers} == {401}
    assert len({answer.text for answer in answers}) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize(("status", "visibility"), HIDDEN)
async def test_hidden_program_is_visible_to_its_owner_and_admins(
    client: AsyncClient,
    db_session: AsyncSession,
    owner: User,
    admin_auth_headers: dict[str,
                             str],
    status: ProgramStatus,
    visibility: ProgramVisibility,
):
    """
    Owners and admins see a program whatever its state
    """
    program = await ProgramFactory.create(
        db_session,
        owner,
        slug = SLUG,
        status = status,
        visibility = visibility,
    )

    for headers in (bearer(owner), admin_auth_headers):
        for url in read_urls(program):
            assert (await client.get(url, headers = headers)).status_code == 200


@pytest.mark.asyncio
@pytest.mark.parametrize(("status", "visibility"), VISIBLE)
async def test_other_programs_are_readable_by_anyone_with_the_link(
    client: AsyncClient,
    db_session: AsyncSession,
    owner: User,
    status: ProgramStatus,
    visibility: ProgramVisibility,
):
    """
    Private means unlisted, and paused or closed programs keep their page
    """
    program = await ProgramFactory.create(
        db_session,
        owner,
        slug = SLUG,
        status = status,
        visibility = visibility,
    )

    for url in read_urls(program):
        assert (await client.get(url)).status_code == 200


@pytest.mark.asyncio
async def test_deactivated_owner_is_treated_as_anonymous(
    client: AsyncClient,
    db_session: AsyncSession,
):
    """
    A token that outlives its account opens nothing hidden
    """
    former_owner = await UserFactory.create(db_session, is_active = False)
    program = await ProgramFactory.create(
        db_session,
        former_owner,
        slug = SLUG,
        status = ProgramStatus.DRAFT,
    )

    response = await client.get(
        f"{URL_PROGRAMS}/{program.slug}",
        headers = bearer(former_owner),
    )

    assert response.status_code == 401


@pytest.mark.asyncio
@pytest.mark.parametrize(("status", "visibility"), HIDDEN)
async def test_hidden_program_takes_no_reports_from_other_users(
    client: AsyncClient,
    db_session: AsyncSession,
    owner: User,
    auth_headers: dict[str,
                       str],
    status: ProgramStatus,
    visibility: ProgramVisibility,
):
    """
    A program that cannot be seen cannot be reported to either
    """
    program = await ProgramFactory.create(
        db_session,
        owner,
        slug = SLUG,
        status = status,
        visibility = visibility,
    )

    response = await client.post(
        URL_REPORTS,
        headers = auth_headers,
        json = {
            "program_id": str(program.id),
            "title": "Stored XSS",
            "description": "The comment field is not escaped",
        },
    )

    assert response.status_code == 404


@pytest.mark.asyncio
async def test_unlisted_program_takes_reports(
    client: AsyncClient,
    db_session: AsyncSession,
    owner: User,
    auth_headers: dict[str,
                       str],
):
    """
    Anyone who has the link to a private program can report to it
    """
    program = await ProgramFactory.create(
        db_session,
        owner,
        visibility = ProgramVisibility.PRIVATE,
    )

    response = await client.post(
        URL_REPORTS,
        headers = auth_headers,
        json = {
            "program_id": str(program.id),
            "title": "Stored XSS",
            "description": "The comment field is not escaped",
        },
    )

    assert response.status_code == 201
