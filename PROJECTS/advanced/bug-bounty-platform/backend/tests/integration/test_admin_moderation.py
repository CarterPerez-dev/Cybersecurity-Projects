"""
©AngelaMos | 2026
test_admin_moderation.py

Tests for what admins can do with the programs and reports of others

An admin can set any status, also one that triage would refuse. One test
puts a thousand newer reports on top, because an edit has to reach the
oldest one too.

Tests:
  Every program and report can be edited, however old
  The times of a report follow its status, forwards and back
  Fields that are not stored and severities that do not exist are refused
  The severity filter uses the final severity as soon as there is one
  The status filter of both lists leaves nothing else, and counts the same

Connects to:
  admin/routes.py - the routes under test
  conftest.py - factories for users, programs and reports
"""

import pytest
from httpx import AsyncClient
from sqlalchemy import insert
from sqlalchemy.ext.asyncio import AsyncSession

from config import ProgramStatus, ReportStatus, Severity
from conftest import ProgramFactory, ReportFactory, UserFactory
from report.Report import Report
from user.User import User


URL_ADMIN_PROGRAMS = "/v1/admin/programs"
URL_ADMIN_REPORTS = "/v1/admin/reports"

NEWER_REPORTS = 1000


@pytest.fixture
async def company(db_session: AsyncSession) -> User:
    """
    User who owns the programs under test
    """
    return await UserFactory.create(db_session, email = "company@test.com")


@pytest.mark.asyncio
async def test_admin_can_edit_every_program(
    client: AsyncClient,
    db_session: AsyncSession,
    company: User,
    test_user: User,
    admin_auth_headers: dict[str,
                             str],
):
    """
    An edit works on the oldest program as well as on the newest
    """
    programs = [
        await ProgramFactory.create(db_session,
                                    company,
                                    slug = f"program-{number}") for number in range(3)
    ]
    await ReportFactory.create(db_session, programs[0], test_user)

    responses = [
        await client.patch(
            f"{URL_ADMIN_PROGRAMS}/{program.id}",
            headers = admin_auth_headers,
            json = {"status": "closed"},
        ) for program in programs
    ]

    assert [response.status_code for response in responses] == [200, 200, 200]
    assert [response.json()["report_count"] for response in responses] == [1, 0, 0]
    for program, response in zip(programs, responses, strict = True):
        await db_session.refresh(program)
        assert program.status == ProgramStatus.CLOSED
        assert response.json()["slug"] == program.slug
        assert response.json()["status"] == "closed"
        assert response.json()["company_email"] == company.email


@pytest.mark.asyncio
async def test_admin_can_edit_a_report_however_old(
    client: AsyncClient,
    db_session: AsyncSession,
    company: User,
    test_user: User,
    admin_auth_headers: dict[str,
                             str],
):
    """
    An edit works on a report with a thousand newer ones above it
    """
    program = await ProgramFactory.create(db_session, company)
    oldest = await ReportFactory.create(db_session, program, test_user)
    await db_session.execute(
        insert(Report),
        [
            {
                "program_id": program.id,
                "researcher_id": test_user.id,
                "title": "Open redirect",
                "description": "The next parameter is not checked",
            }
        ] * NEWER_REPORTS,
    )

    response = await client.patch(
        f"{URL_ADMIN_REPORTS}/{oldest.id}",
        headers = admin_auth_headers,
        json = {"status": "accepted"},
    )

    assert response.status_code == 200
    assert response.json()["status"] == "accepted"
    assert response.json()["program_slug"] == program.slug
    assert response.json()["researcher_email"] == test_user.email
    await db_session.refresh(oldest)
    assert oldest.status == ReportStatus.ACCEPTED


@pytest.mark.asyncio
async def test_admin_override_keeps_the_times_in_step_with_the_status(
    client: AsyncClient,
    db_session: AsyncSession,
    company: User,
    test_user: User,
    admin_auth_headers: dict[str,
                             str],
):
    """
    An admin can skip the workflow and go back, and no time contradicts the status
    """
    program = await ProgramFactory.create(db_session, company)
    report = await ReportFactory.create(db_session, program, test_user)

    for status, stamped in (
        ("disclosed", {"disclosed_at"}),
        ("resolved", {"resolved_at"}),
        ("triaging", {"triaged_at"}),
        ("resolved", {"triaged_at", "resolved_at"}),
        ("new", set()),
    ):
        response = await client.patch(
            f"{URL_ADMIN_REPORTS}/{report.id}",
            headers = admin_auth_headers,
            json = {"status": status},
        )
        await db_session.refresh(report)

        assert response.status_code == 200
        assert stamped == {
            name
            for name in ("triaged_at", "resolved_at", "disclosed_at")
            if getattr(report, name) is not None
        }


@pytest.mark.asyncio
async def test_admin_edits_refuse_fields_that_are_not_stored(
    client: AsyncClient,
    db_session: AsyncSession,
    company: User,
    test_user: User,
    admin_auth_headers: dict[str,
                             str],
):
    """
    A note or a flag with no column behind it is an error, not a silent loss
    """
    program = await ProgramFactory.create(db_session, company)
    report = await ReportFactory.create(db_session, program, test_user)

    note = await client.patch(
        f"{URL_ADMIN_REPORTS}/{report.id}",
        headers = admin_auth_headers,
        json = {
            "status": "accepted",
            "admin_notes": "Confirmed by phone"
        },
    )
    flag = await client.patch(
        f"{URL_ADMIN_PROGRAMS}/{program.id}",
        headers = admin_auth_headers,
        json = {"is_featured": True},
    )

    assert note.status_code == 422
    assert flag.status_code == 422
    await db_session.refresh(report)
    assert report.status == ReportStatus.NEW


@pytest.mark.asyncio
async def test_severity_filter_uses_the_severity_the_table_shows(
    client: AsyncClient,
    db_session: AsyncSession,
    company: User,
    test_user: User,
    admin_auth_headers: dict[str,
                             str],
):
    """
    The final severity counts as soon as there is one, before that the submitted one
    """
    program = await ProgramFactory.create(db_session, company)
    raised = await ReportFactory.create(
        db_session,
        program,
        test_user,
        severity_submitted = Severity.LOW,
        severity_final = Severity.CRITICAL,
    )
    untriaged = await ReportFactory.create(
        db_session,
        program,
        test_user,
        severity_submitted = Severity.LOW,
    )

    found = {}
    for severity in ("critical", "low", "high"):
        response = await client.get(
            URL_ADMIN_REPORTS,
            headers = admin_auth_headers,
            params = {"severity": severity},
        )
        page = response.json()
        found[severity] = [item["id"] for item in page["items"]]
        assert page["total"] == len(page["items"])

    assert found == {
        "critical": [str(raised.id)],
        "low": [str(untriaged.id)],
        "high": [],
    }


@pytest.mark.asyncio
async def test_status_filter_leaves_the_entries_with_that_status(
    client: AsyncClient,
    db_session: AsyncSession,
    company: User,
    test_user: User,
    admin_auth_headers: dict[str,
                             str],
):
    """
    The number of entries is counted with the same filter, so the pages fit the list
    """
    active = await ProgramFactory.create(db_session, company)
    closed = await ProgramFactory.create(
        db_session,
        company,
        slug = "closed",
        status = ProgramStatus.CLOSED,
    )
    new = await ReportFactory.create(db_session, active, test_user)
    resolved = await ReportFactory.create(
        db_session,
        active,
        test_user,
        status = ReportStatus.RESOLVED,
    )

    for url, entries in (
        (URL_ADMIN_PROGRAMS, {"active": active, "closed": closed}),
        (URL_ADMIN_REPORTS, {"new": new, "resolved": resolved}),
    ):
        for status, entry in entries.items():
            response = await client.get(
                url,
                headers = admin_auth_headers,
                params = {"status": status},
            )
            page = response.json()
            assert [item["id"] for item in page["items"]] == [str(entry.id)]
            assert page["total"] == 1


@pytest.mark.asyncio
async def test_unknown_severity_is_a_client_error(
    client: AsyncClient,
    admin_auth_headers: dict[str,
                             str],
):
    """
    The filter takes the severities that exist
    """
    response = await client.get(
        URL_ADMIN_REPORTS,
        headers = admin_auth_headers,
        params = {"severity": "bogus"},
    )

    assert response.status_code == 422
