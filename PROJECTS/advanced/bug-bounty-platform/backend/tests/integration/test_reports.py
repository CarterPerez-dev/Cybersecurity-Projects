"""
©AngelaMos | 2026
test_reports.py

Tests for submitting, reading and discussing reports

A report has two sides, the researcher who wrote it and the owner of the
program. Nobody else can open it, admins included. The company's decisions
about a report are in test_triage.py.

Tests:
  A paused or closed program takes no report, and nobody can report to their own
  The researcher never sees internal notes and cannot write any
  Comments start with the newest, and the inbox covers all own programs
  The researcher can edit the text until the report is closed, and is told so then

Connects to:
  report/routes.py - the routes under test
  conftest.py - ProgramFactory, ReportFactory, UserFactory and bearer
"""

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from config import COMMENTS_PER_PAGE, ProgramStatus, ReportStatus
from conftest import ProgramFactory, ReportFactory, UserFactory, bearer
from program.Program import Program
from report.Comment import Comment
from report.Report import Report
from user.User import User


URL_REPORTS = "/v1/reports"
URL_INBOX = "/v1/reports/inbox"

ANSWER = "Which browser did you use?"
NOTE = "Our own scanner has this one in its backlog"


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
    Report from the test user to the program
    """
    return await ReportFactory.create(db_session, program, test_user)


@pytest.mark.asyncio
async def test_report_needs_an_active_program_of_somebody_else(
    client: AsyncClient,
    db_session: AsyncSession,
    owner: User,
    test_user: User,
    program: Program,
):
    """
    A paused or closed program takes no reports, and nobody reports to their own
    """
    paused, closed = [
        await ProgramFactory.create(db_session, owner, slug = status, status = status)
        for status in (ProgramStatus.PAUSED, ProgramStatus.CLOSED)
    ]

    for reporter, target, expected in (
        (test_user, program, (201, None)),
        (test_user, paused, (422, "ProgramNotActive")),
        (test_user, closed, (422, "ProgramNotActive")),
        (owner, program, (422, "CannotSubmitToOwnProgram")),
    ):
        response = await client.post(
            URL_REPORTS,
            headers = bearer(reporter),
            json = {
                "program_id": str(target.id),
                "title": "Stored XSS",
                "description": "The comment field is not escaped",
            },
        )
        assert (response.status_code, response.json().get("type")) == expected


@pytest.mark.asyncio
async def test_only_the_two_sides_can_open_a_report(
    client: AsyncClient,
    db_session: AsyncSession,
    owner: User,
    test_user: User,
    admin_user: User,
    report: Report,
):
    """
    For everybody else the report does not exist, and that includes admins
    """
    stranger = await UserFactory.create(db_session)
    url = f"{URL_REPORTS}/{report.id}"

    for reader, expected in (
        (test_user, [200, 200, 201]),
        (owner, [200, 200, 201]),
        (stranger, [404, 404, 404]),
        (admin_user, [404, 404, 404]),
    ):
        headers = bearer(reader)
        opened = await client.get(url, headers = headers)
        comments = await client.get(f"{url}/comments", headers = headers)
        answer = await client.post(
            f"{url}/comments",
            headers = headers,
            json = {"content": ANSWER},
        )

        assert expected == [
            opened.status_code,
            comments.status_code,
            answer.status_code,
        ]


@pytest.mark.asyncio
async def test_internal_notes_stay_with_the_company(
    client: AsyncClient,
    owner: User,
    test_user: User,
    report: Report,
):
    """
    The researcher sees the answers of the company, but not what it writes for itself
    """
    url = f"{URL_REPORTS}/{report.id}"
    for content, is_internal in ((ANSWER, False), (NOTE, True)):
        await client.post(
            f"{url}/comments",
            headers = bearer(owner),
            json = {
                "content": content,
                "is_internal": is_internal
            },
        )

    for reader, visible in ((owner, {ANSWER, NOTE}), (test_user, {ANSWER})):
        response = await client.get(f"{url}/comments", headers = bearer(reader))
        comments = response.json()

        assert {comment["content"] for comment in comments["items"]} == visible
        assert comments["total"] == len(visible)


@pytest.mark.asyncio
async def test_comments_come_in_pages_with_the_newest_first(
    client: AsyncClient,
    db_session: AsyncSession,
    owner: User,
    test_user: User,
    report: Report,
):
    """
    However many there are, a report can be opened and its last comments can be read
    """
    contents = [f"Comment {number}" for number in range(COMMENTS_PER_PAGE + 3)]
    for content in contents:
        db_session.add(
            Comment(
                report_id = report.id,
                author_id = test_user.id,
                content = content,
            )
        )
        await db_session.flush()
    newest_first = contents[::-1]
    url = f"{URL_REPORTS}/{report.id}"

    detail = await client.get(url, headers = bearer(owner))
    pages = []
    for number in (1, 2, 3):
        response = await client.get(
            f"{url}/comments",
            headers = bearer(owner),
            params = {"page": number},
        )
        pages.append(response.json())

    assert contents[0] not in detail.text
    assert {page["total"] for page in pages} == {len(contents)}
    assert [[item["content"] for item in page["items"]] for page in pages] == [
        newest_first[: COMMENTS_PER_PAGE],
        newest_first[COMMENTS_PER_PAGE :],
        [],
    ]


@pytest.mark.asyncio
async def test_researcher_cannot_write_internal_notes(
    client: AsyncClient,
    test_user: User,
    report: Report,
):
    """
    Such a note would be hidden from the one who wrote it
    """
    response = await client.post(
        f"{URL_REPORTS}/{report.id}/comments",
        headers = bearer(test_user),
        json = {
            "content": ANSWER,
            "is_internal": True
        },
    )

    assert response.status_code == 201
    assert response.json()["is_internal"] is False


@pytest.mark.asyncio
async def test_inbox_holds_the_reports_to_all_own_programs(
    client: AsyncClient,
    db_session: AsyncSession,
    owner: User,
    test_user: User,
    program: Program,
    report: Report,
):
    """
    Each of them is on one page, and no report to another company is on any
    """
    second = await ProgramFactory.create(db_session, owner, slug = "second")
    foreign = await ProgramFactory.create(db_session, test_user, slug = "foreign")
    await ReportFactory.create(db_session, foreign, owner)
    expected = [str(report.id)]
    for target in (program, second):
        own = await ReportFactory.create(db_session, target, test_user)
        expected.append(str(own.id))

    found = []
    for number in (1, 2):
        response = await client.get(
            URL_INBOX,
            headers = bearer(owner),
            params = {
                "page": number,
                "size": 2
            },
        )
        page = response.json()
        assert page["total"] == len(expected)
        found += [item["id"] for item in page["items"]]

    assert sorted(found) == sorted(expected)


@pytest.mark.asyncio
async def test_only_the_owner_can_list_the_reports_to_a_program(
    client: AsyncClient,
    db_session: AsyncSession,
    owner: User,
    test_user: User,
    program: Program,
    report: Report,
):
    """
    The list can be narrowed down to one status
    """
    triaging = await ReportFactory.create(
        db_session,
        program,
        test_user,
        status = ReportStatus.TRIAGING,
    )
    url = f"{URL_REPORTS}/program/{program.id}"

    complete = await client.get(url, headers = bearer(owner))
    filtered = await client.get(
        url,
        headers = bearer(owner),
        params = {"status_filter": "triaging"},
    )
    refused = await client.get(url, headers = bearer(test_user))

    assert complete.json()["total"] == 2
    assert filtered.json()["total"] == 1
    assert [item["id"] for item in filtered.json()["items"]] == [str(triaging.id)]
    assert refused.status_code == 403


@pytest.mark.asyncio
async def test_researcher_can_edit_a_report_until_it_is_closed(
    client: AsyncClient,
    db_session: AsyncSession,
    owner: User,
    test_user: User,
    report: Report,
):
    """
    The company triages what it was sent, so it cannot change the text
    """
    url = f"{URL_REPORTS}/{report.id}"
    change = {"title": "Stored XSS in the profile"}

    edited = await client.patch(url, headers = bearer(test_user), json = change)
    refused = await client.patch(url, headers = bearer(owner), json = change)
    report.move_to(ReportStatus.ACCEPTED)
    await db_session.flush()
    too_late = {"title": "Reflected XSS"}
    closed = await client.patch(url, headers = bearer(test_user), json = too_late)
    stored = await client.get(url, headers = bearer(test_user))

    assert edited.status_code == 200
    assert edited.json()["title"] == change["title"]
    assert refused.status_code == 403
    assert (closed.status_code, closed.json()["type"]) == (409, "ReportClosed")
    assert stored.json()["title"] == change["title"]
