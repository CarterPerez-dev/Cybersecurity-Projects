"""
©AngelaMos | 2026
test_text_limits.py

Tests for the length of texts, and for lists without the long ones

The columns for long texts have no length, so only the schemas can refuse
one that is too long. LIST_URLS is kept by hand, so a new list of programs
or reports has to be added there.

Tests:
  The texts of reports, comments, programs and assets end at their limit
  A program takes PROGRAM_ASSETS_MAX assets and no more
  An admin cannot give a program a longer name than its owner can
  Lists of programs and reports leave out the long texts and never load them

Connects to:
  routes.py of program, report and admin - the routes under test
  repository.py of program, report and admin - the queries of the lists
  conftest.py - factories, bearer and session_factory
"""

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from admin.repository import AdminRepository
from config import (
    ASSET_DESCRIPTION_MAX_LENGTH,
    COMMENT_MAX_LENGTH,
    PROGRAM_ASSETS_MAX,
    PROGRAM_DESCRIPTION_MAX_LENGTH,
    PROGRAM_EXCERPT_LENGTH,
    PROGRAM_NAME_MAX_LENGTH,
    PROGRAM_RULES_MAX_LENGTH,
    REPORT_DESCRIPTION_MAX_LENGTH,
    REPORT_IMPACT_MAX_LENGTH,
    REPORT_STEPS_MAX_LENGTH,
    UserRole,
)
from conftest import ProgramFactory, ReportFactory, UserFactory, bearer
from program.Asset import Asset
from program.Program import Program
from program.repository import ProgramRepository
from report.Report import Report
from report.repository import ReportRepository
from user.User import User


URL_PROGRAMS = "/v1/programs"
URL_REPORTS = "/v1/reports"
URL_ADMIN_PROGRAMS = "/v1/admin/programs"

ASSET = {"identifier": "api.example.com"}

REPORT_FIELDS = [
    ("description",
     REPORT_DESCRIPTION_MAX_LENGTH),
    ("steps_to_reproduce",
     REPORT_STEPS_MAX_LENGTH),
    ("impact",
     REPORT_IMPACT_MAX_LENGTH),
]

PROGRAM_FIELDS = [
    ("description",
     PROGRAM_DESCRIPTION_MAX_LENGTH),
    ("rules",
     PROGRAM_RULES_MAX_LENGTH),
]

LIST_URLS = [
    "/v1/programs",
    "/v1/programs/mine",
    "/v1/reports",
    "/v1/reports/inbox",
    "/v1/reports/program/{program_id}",
    "/v1/admin/programs",
    "/v1/admin/reports",
]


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


@pytest.fixture
async def longest(db_session: AsyncSession) -> Program:
    """
    Program with a report, both by one admin and with texts as long as they can be
    """
    admin = await UserFactory.create(db_session, role = UserRole.ADMIN)
    program = await ProgramFactory.create(db_session, admin)
    report = await ReportFactory.create(db_session, program, admin)
    program.description = "a" * PROGRAM_DESCRIPTION_MAX_LENGTH
    program.rules = "a" * PROGRAM_RULES_MAX_LENGTH
    for field, limit in REPORT_FIELDS:
        setattr(report, field, "a" * limit)
    await db_session.flush()
    return program


@pytest.mark.asyncio
@pytest.mark.parametrize(("field", "limit"), REPORT_FIELDS)
async def test_submitted_report_text_is_bounded(
    client: AsyncClient,
    auth_headers: dict[str,
                       str],
    program: Program,
    field: str,
    limit: int,
):
    """
    A report takes text up to the limit and refuses one character more
    """
    codes = []
    for length in (limit, limit + 1):
        response = await client.post(
            URL_REPORTS,
            headers = auth_headers,
            json = {
                "program_id": str(program.id),
                "title": "Stored XSS",
                "description": "The comment field is not escaped",
                field: "a" * length,
            },
        )
        codes.append(response.status_code)

    assert codes == [201, 422]


@pytest.mark.asyncio
@pytest.mark.parametrize(("field", "limit"), REPORT_FIELDS)
async def test_edited_report_text_is_bounded(
    client: AsyncClient,
    auth_headers: dict[str,
                       str],
    report: Report,
    field: str,
    limit: int,
):
    """
    Editing a report applies the same limits as submitting it
    """
    codes = []
    for length in (limit, limit + 1):
        response = await client.patch(
            f"{URL_REPORTS}/{report.id}",
            headers = auth_headers,
            json = {field: "a" * length},
        )
        codes.append(response.status_code)

    assert codes == [200, 422]


@pytest.mark.asyncio
async def test_comment_text_is_bounded(
    client: AsyncClient,
    auth_headers: dict[str,
                       str],
    report: Report,
):
    """
    A comment takes text up to the limit and refuses one character more
    """
    codes = []
    for length in (COMMENT_MAX_LENGTH, COMMENT_MAX_LENGTH + 1):
        response = await client.post(
            f"{URL_REPORTS}/{report.id}/comments",
            headers = auth_headers,
            json = {"content": "a" * length},
        )
        codes.append(response.status_code)

    assert codes == [201, 422]


@pytest.mark.asyncio
@pytest.mark.parametrize(("field", "limit"), PROGRAM_FIELDS)
async def test_program_text_is_bounded(
    client: AsyncClient,
    owner: User,
    program: Program,
    field: str,
    limit: int,
):
    """
    Creating and editing a program apply the same limit
    """
    codes = []
    for length in (limit, limit + 1):
        text = "a" * length
        created = await client.post(
            URL_PROGRAMS,
            headers = bearer(owner),
            json = {
                "name": "Acme",
                "slug": f"program-{length}",
                field: text
            },
        )
        edited = await client.patch(
            f"{URL_PROGRAMS}/{program.id}",
            headers = bearer(owner),
            json = {field: text},
        )
        codes.append((created.status_code, edited.status_code))

    assert codes == [(201, 200), (422, 422)]


@pytest.mark.asyncio
async def test_asset_description_is_bounded(
    client: AsyncClient,
    owner: User,
    program: Program,
):
    """
    Adding and editing an asset apply the same limit
    """
    url = f"{URL_PROGRAMS}/{program.id}/assets"
    longest = {
        "identifier": "api.example.com",
        "description": "a" * ASSET_DESCRIPTION_MAX_LENGTH,
    }
    too_long = {**longest, "description": longest["description"] + "a"}

    created = await client.post(url, headers = bearer(owner), json = longest)
    refused = await client.post(url, headers = bearer(owner), json = too_long)
    edited = await client.patch(
        f"{url}/{created.json()['id']}",
        headers = bearer(owner),
        json = too_long,
    )

    assert created.status_code == 201
    assert refused.status_code == 422
    assert edited.status_code == 422


@pytest.mark.asyncio
async def test_number_of_assets_is_bounded(
    client: AsyncClient,
    db_session: AsyncSession,
    owner: User,
    program: Program,
):
    """
    Everybody who opens the program gets all of them at once
    """
    url = f"{URL_PROGRAMS}/{program.id}/assets"
    headers = bearer(owner)
    db_session.add_all(
        Asset(program_id = program.id,
              identifier = f"{number}.example.com")
        for number in range(PROGRAM_ASSETS_MAX - 1)
    )
    await db_session.flush()

    last = await client.post(url, headers = headers, json = ASSET)
    refused = await client.post(url, headers = headers, json = ASSET)
    await client.delete(f"{url}/{last.json()['id']}", headers = headers)
    replaced = await client.post(url, headers = headers, json = ASSET)

    assert last.status_code == 201
    assert refused.status_code == 422
    assert str(PROGRAM_ASSETS_MAX) in refused.json()["detail"]
    assert replaced.status_code == 201


@pytest.mark.asyncio
async def test_program_name_set_by_an_admin_is_bounded(
    client: AsyncClient,
    admin_auth_headers: dict[str,
                             str],
    program: Program,
):
    """
    The admin override applies the limit owners have
    """
    response = await client.patch(
        f"{URL_ADMIN_PROGRAMS}/{program.id}",
        headers = admin_auth_headers,
        json = {"name": "a" * (PROGRAM_NAME_MAX_LENGTH + 1)},
    )

    assert response.status_code == 422


@pytest.mark.asyncio
@pytest.mark.parametrize("url", LIST_URLS)
async def test_lists_leave_out_the_long_texts(
    client: AsyncClient,
    db_session: AsyncSession,
    longest: Program,
    url: str,
):
    """
    A page can have a hundred entries, and each would bring all of its text along
    """
    admin = await db_session.get(User, longest.company_id)

    response = await client.get(
        url.format(program_id = longest.id),
        headers = bearer(admin),
    )

    [entry] = response.json()["items"]
    assert max(len(str(value)) for value in entry.values()) <= PROGRAM_EXCERPT_LENGTH


@pytest.mark.asyncio
async def test_lists_do_not_even_load_the_long_texts(
    session_factory: async_sessionmaker[AsyncSession],
    longest: Program,
):
    """
    Text that is loaded takes up memory, whether it ends up in the answer or not
    """
    async with session_factory() as session:
        lists = [
            await ProgramRepository.get_public_programs(session),
            await ProgramRepository.get_by_company(session,
                                                   longest.company_id),
            await ReportRepository.get_by_researcher(session,
                                                     longest.company_id),
            await ReportRepository.get_by_program(session,
                                                  longest.id),
            await ReportRepository.get_inbox_for_company(session,
                                                         longest.company_id),
            await AdminRepository.get_all_programs(session),
            await AdminRepository.get_all_reports(session),
        ]
        loaded = {name for entry in session for name in vars(entry)}

    assert all(lists)
    assert loaded >= {"slug", "title"}
    assert loaded.isdisjoint({"rules", *dict(REPORT_FIELDS)})
