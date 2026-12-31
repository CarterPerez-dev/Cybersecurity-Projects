"""
©AngelaMos | 2026
test_input_validation.py

Tests for input that the API refuses with a 422

Each request has a value that the app can read and has no use for, such as
page 10**20, NaN as a password or null as a name. LIST_URLS is kept by
hand, so a new route with page numbers has to be added there.

Tests:
  Page numbers end where a PostgreSQL integer ends
  The answer names the broken rule and does not repeat a password
  Slugs that no program can have are refused, and so is the name of a route
  null clears a field only if the field can be empty

Connects to:
  program/routes.py - its router tells which slugs are routes
  factory.py - validation_exception_handler writes the answer
  conftest.py - client, factories and bearer
"""

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from config import UserRole
from conftest import ProgramFactory, ReportFactory, UserFactory, bearer
from program.Program import Program
from program.routes import router as program_router
from report.Report import Report
from user.User import User


URL_USERS = "/v1/users"
URL_PROGRAMS = "/v1/programs"
URL_REPORTS = "/v1/reports"

PASSWORD = "ValidPass123"

LIST_URLS = [
    "/v1/programs",
    "/v1/programs/mine",
    "/v1/reports",
    "/v1/reports/inbox",
    "/v1/reports/program/{program_id}",
    "/v1/reports/{report_id}/comments",
    "/v1/admin/programs",
    "/v1/admin/reports",
    "/v1/admin/users",
]

NOT_JSON = ["NaN", "Infinity", "-Infinity", "1e400", r'"\ud800"']


@pytest.fixture
async def owner(db_session: AsyncSession) -> User:
    """
    User who owns the program under test
    """
    return await UserFactory.create(db_session)


@pytest.fixture
async def program(db_session: AsyncSession, owner: User) -> Program:
    """
    Program that accepts reports
    """
    return await ProgramFactory.create(db_session, owner)


@pytest.fixture
async def report(
    db_session: AsyncSession,
    program: Program,
    test_user: User,
) -> Report:
    """
    Open report by the standard test user
    """
    return await ReportFactory.create(db_session, program, test_user)


@pytest.mark.asyncio
@pytest.mark.parametrize("url", LIST_URLS)
async def test_page_number_has_an_end(
    client: AsyncClient,
    db_session: AsyncSession,
    test_user: User,
    url: str,
):
    """
    Pages after the last one are empty, up to a number the database can still skip to
    """
    admin = await UserFactory.create(db_session, role = UserRole.ADMIN)
    program = await ProgramFactory.create(db_session, admin)
    report = await ReportFactory.create(db_session, program, test_user)
    url = url.format(program_id = program.id, report_id = report.id)

    answers = {}
    for page in (2**31 - 1, 2**31, 10**18, 10**20):
        response = await client.get(
            url,
            headers = bearer(admin),
            params = {"page": page},
        )
        answers[page] = response.status_code

    assert answers == {2**31 - 1: 200, 2**31: 422, 10**18: 422, 10**20: 422}


@pytest.mark.asyncio
@pytest.mark.parametrize("value", NOT_JSON)
async def test_rejected_value_does_not_break_the_answer(
    client: AsyncClient,
    value: str,
):
    """
    Python reads numbers and characters from a request that no response can contain
    """
    body = f'{{"email": "new@example.com", "password": {value}}}'

    response = await client.post(
        URL_USERS,
        content = body,
        headers = {"Content-Type": "application/json"},
    )

    assert response.status_code == 422
    assert response.json()["detail"][0]["loc"] == ["body", "password"]


@pytest.mark.asyncio
async def test_answer_names_the_broken_rule_and_not_the_password(client: AsyncClient):
    """
    The frontend shows the message as it is, and the input is nobody else's business
    """
    response = await client.post(
        URL_USERS,
        json = {
            "email": "new@example.com",
            "password": "correcthorse"
        },
    )

    assert response.status_code == 422
    assert response.json() == {
        "detail": [
            {
                "loc": ["body",
                        "password"],
                "msg": "Password must contain at least one uppercase letter",
                "type": "value_error",
            }
        ]
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("slug", ["%00", "a%00b", "a" * 101, "Acme", "a_b"])
async def test_program_is_not_looked_up_under_an_impossible_slug(
    client: AsyncClient,
    auth_headers: dict[str,
                       str],
    slug: str,
):
    """
    Whoever asks, a slug that no program can have is an input error
    """
    anonymous = await client.get(f"{URL_PROGRAMS}/{slug}")
    signed_in = await client.get(f"{URL_PROGRAMS}/{slug}", headers = auth_headers)

    assert anonymous.status_code == 422
    assert signed_in.status_code == 422


@pytest.mark.asyncio
async def test_slug_that_is_a_route_cannot_be_taken(
    client: AsyncClient,
    owner: User,
):
    """
    /programs/mine lists the own programs, so a program called that has no page
    """
    routes = {
        route.path.removeprefix(program_router.prefix).strip("/")
        for route in program_router.routes
    }
    taken = {path for path in routes if path and "{" not in path}
    assert "mine" in taken

    for slug in taken:
        response = await client.post(
            URL_PROGRAMS,
            headers = bearer(owner),
            json = {
                "name": "Acme",
                "slug": slug
            },
        )
        assert response.status_code == 422
        assert slug in response.json()["detail"][0]["msg"]


@pytest.mark.asyncio
async def test_null_does_not_empty_a_required_field(
    client: AsyncClient,
    owner: User,
    test_user: User,
    program: Program,
    report: Report,
):
    """
    Leaving a field out keeps it, null is for the fields that can be empty
    """
    program_url = f"{URL_PROGRAMS}/{program.id}"
    report_url = f"{URL_REPORTS}/{report.id}"

    refused = [
        await client.patch(program_url,
                           headers = bearer(owner),
                           json = {"name": None}),
        await
        client.patch(report_url,
                     headers = bearer(test_user),
                     json = {"title": None}),
        await client.patch(
            f"{report_url}/triage",
            headers = bearer(owner),
            json = {"status": None}
        ),
    ]
    cleared = await client.patch(
        program_url,
        headers = bearer(owner),
        json = {"rules": None},
    )

    assert [response.status_code for response in refused] == [422, 422, 422]
    assert cleared.status_code == 200
    assert cleared.json()["name"] == program.name
    assert cleared.json()["rules"] is None
