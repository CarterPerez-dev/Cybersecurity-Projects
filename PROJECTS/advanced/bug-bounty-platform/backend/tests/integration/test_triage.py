"""
©AngelaMos | 2026
test_triage.py

Tests for triage, and for the bounties and points that come out of it

WORKFLOW and POINTS repeat the rules of Report.py by hand, so whoever
changes a rule there has to change it here as well.

Tests:
  Statuses follow the workflow, and a stage is stamped when first reached
  A duplicate links to an original report of the same program
  A CVSS score is sent as a JSON number
  Bounties and points count for accepted, resolved and disclosed reports
  The statistics of a user and the user list for admins give the same score
  The researcher cannot triage their own report, strangers are not tried

Connects to:
  report/routes.py, admin/routes.py - triage, statistics and the user list
  conftest.py - ProgramFactory, ReportFactory, UserFactory and bearer
"""

from uuid import UUID, uuid4

import pytest
from httpx import AsyncClient, Response
from sqlalchemy.ext.asyncio import AsyncSession

from config import ReportStatus, Severity
from conftest import ProgramFactory, ReportFactory, UserFactory, bearer
from program.Program import Program
from report.Report import Report
from user.User import User


URL_REPORTS = "/v1/reports"
URL_STATS = "/v1/reports/stats"
URL_ADMIN_STATS = "/v1/admin/stats"
URL_ADMIN_USERS = "/v1/admin/users"

BOUNTY = 500000

POINTS = {
    "critical": 40,
    "high": 20,
    "medium": 10,
    "low": 5,
    "informational": 1,
}

WORKFLOW = {
    "new": {"triaging"},
    "triaging": {
        "needs_more_info",
        "accepted",
        "duplicate",
        "informative",
        "not_applicable",
    },
    "needs_more_info": {"triaging"},
    "accepted": {"resolved"},
    "resolved": {"disclosed"},
    "duplicate": set(),
    "informative": set(),
    "not_applicable": set(),
    "disclosed": set(),
}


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


async def triage(
    client: AsyncClient,
    owner: User,
    report_id: UUID,
    **changes: object,
) -> Response:
    """
    Send a triage update as the owner of the program
    """
    return await client.patch(
        f"{URL_REPORTS}/{report_id}/triage",
        headers = bearer(owner),
        json = changes,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("current", list(ReportStatus))
async def test_status_moves_only_along_the_workflow(
    client: AsyncClient,
    db_session: AsyncSession,
    test_user: User,
    owner: User,
    program: Program,
    current: ReportStatus,
):
    """
    Every step that is not part of the workflow is refused and changes nothing
    """
    for target in ReportStatus:
        report = await ReportFactory.create(
            db_session,
            program,
            test_user,
            status = current,
        )

        response = await triage(client, owner, report.id, status = target)

        await db_session.refresh(report)
        if target == current or target in WORKFLOW[current]:
            assert response.status_code == 200
            assert report.status == target
        else:
            assert response.status_code == 422
            assert response.json()["type"] == "InvalidStatusTransition"
            assert report.status == current


@pytest.mark.asyncio
async def test_each_stage_is_stamped_when_it_is_first_reached(
    client: AsyncClient,
    db_session: AsyncSession,
    test_user: User,
    owner: User,
    program: Program,
):
    """
    Asking a question and coming back does not move the time of the first triage
    """
    report = await ReportFactory.create(db_session, program, test_user)

    first = (await triage(client, owner, report.id, status = "triaging")).json()
    await triage(client, owner, report.id, status = "needs_more_info")
    again = (await triage(client, owner, report.id, status = "triaging")).json()
    accepted = (await triage(client, owner, report.id, status = "accepted")).json()
    resolved = (await triage(client, owner, report.id, status = "resolved")).json()
    disclosed = (await triage(client, owner, report.id, status = "disclosed")).json()

    assert first["triaged_at"] is not None
    assert again["triaged_at"] == first["triaged_at"]
    assert accepted["resolved_at"] is None
    assert resolved["resolved_at"] is not None
    assert resolved["disclosed_at"] is None
    assert disclosed["disclosed_at"] is not None
    assert disclosed["resolved_at"] == resolved["resolved_at"]


@pytest.mark.asyncio
async def test_other_fields_can_change_without_a_new_status(
    client: AsyncClient,
    db_session: AsyncSession,
    test_user: User,
    owner: User,
    program: Program,
):
    """
    Correcting a closed report works, also if the current status is sent along
    """
    report = await ReportFactory.create(
        db_session,
        program,
        test_user,
        status = ReportStatus.DISCLOSED,
    )

    response = await triage(
        client,
        owner,
        report.id,
        status = "disclosed",
        cwe_id = "CWE-79",
    )

    assert response.status_code == 200
    assert response.json()["cwe_id"] == "CWE-79"
    assert response.json()["disclosed_at"] is None


@pytest.mark.asyncio
@pytest.mark.parametrize("score", [0, 9.8, 10])
async def test_score_is_a_number_for_whoever_reads_the_report(
    client: AsyncClient,
    db_session: AsyncSession,
    test_user: User,
    owner: User,
    program: Program,
    score: float,
):
    """
    The database stores a decimal, which JSON would show as text without a rule for it
    """
    report = await ReportFactory.create(db_session, program, test_user)

    await triage(client, owner, report.id, cvss_score = score)
    detail = await client.get(
        f"{URL_REPORTS}/{report.id}",
        headers = bearer(test_user),
    )
    listed = await client.get(URL_REPORTS, headers = bearer(test_user))

    scores = [detail.json()["cvss_score"], listed.json()["items"][0]["cvss_score"]]
    assert scores == [score, score]
    assert {type(value) for value in scores} == {float}


@pytest.mark.asyncio
async def test_report_can_be_linked_to_the_one_it_duplicates(
    client: AsyncClient,
    db_session: AsyncSession,
    test_user: User,
    owner: User,
    program: Program,
):
    """
    The link points at another report in the same program
    """
    original = await ReportFactory.create(db_session, program, test_user)
    report = await ReportFactory.create(
        db_session,
        program,
        test_user,
        status = ReportStatus.TRIAGING,
    )

    response = await triage(
        client,
        owner,
        report.id,
        status = "duplicate",
        duplicate_of_id = str(original.id),
    )

    assert response.status_code == 200
    assert response.json()["duplicate_of_id"] == str(original.id)


@pytest.mark.asyncio
async def test_report_cannot_duplicate_an_unsuitable_one(
    client: AsyncClient,
    db_session: AsyncSession,
    test_user: User,
    owner: User,
    program: Program,
):
    """
    Links to itself, to other programs, to duplicates and to nothing are refused

    Refusing duplicates also keeps links from ever forming a circle
    """
    other_program = await ProgramFactory.create(db_session, owner, slug = "other")
    foreign = await ReportFactory.create(db_session, other_program, test_user)
    report = await ReportFactory.create(db_session, program, test_user)
    linked = await ReportFactory.create(
        db_session,
        program,
        test_user,
        duplicate_of_id = report.id,
    )
    unlinked = await ReportFactory.create(
        db_session,
        program,
        test_user,
        status = ReportStatus.DUPLICATE,
    )

    for target in (report.id, foreign.id, linked.id, unlinked.id, uuid4()):
        response = await triage(
            client,
            owner,
            report.id,
            duplicate_of_id = str(target),
        )
        assert response.status_code == 422

    await db_session.refresh(report)
    assert report.duplicate_of_id is None


@pytest.mark.asyncio
@pytest.mark.parametrize("status", list(ReportStatus))
async def test_only_bounties_on_accepted_reports_are_earned(
    client: AsyncClient,
    db_session: AsyncSession,
    test_user: User,
    program: Program,
    auth_headers: dict[str,
                       str],
    admin_auth_headers: dict[str,
                             str],
    status: ReportStatus,
):
    """
    The researcher and the platform total count the same reports
    """
    await ReportFactory.create(
        db_session,
        program,
        test_user,
        status = status,
        bounty_amount = BOUNTY,
    )

    earned = (await client.get(URL_STATS, headers = auth_headers)).json()
    paid = (await client.get(URL_ADMIN_STATS, headers = admin_auth_headers)).json()

    is_accepted = status in {"accepted", "resolved", "disclosed"}
    assert earned["accepted_reports"] == int(is_accepted)
    assert earned["total_earned"] == BOUNTY * is_accepted
    assert paid["total_bounties_paid"] == BOUNTY * is_accepted


@pytest.mark.asyncio
async def test_totals_are_zero_without_any_bounty(
    client: AsyncClient,
    db_session: AsyncSession,
    test_user: User,
    program: Program,
    auth_headers: dict[str,
                       str],
    admin_auth_headers: dict[str,
                             str],
):
    """
    Accepted reports without a bounty add nothing
    """
    await ReportFactory.create(
        db_session,
        program,
        test_user,
        status = ReportStatus.ACCEPTED,
    )

    earned = (await client.get(URL_STATS, headers = auth_headers)).json()
    paid = (await client.get(URL_ADMIN_STATS, headers = admin_auth_headers)).json()

    assert earned["total_earned"] == 0
    assert paid["total_bounties_paid"] == 0


async def reputation(
    client: AsyncClient,
    user: User,
    admin_headers: dict[str,
                        str],
) -> int:
    """
    Score on the dashboard of a user, which has to be the one in the list for admins
    """
    stats = (await client.get(URL_STATS, headers = bearer(user))).json()
    users = (await client.get(URL_ADMIN_USERS, headers = admin_headers)).json()

    listed = {item["id"]: item["reputation_score"] for item in users["items"]}
    assert listed[str(user.id)] == stats["reputation_score"]
    return stats["reputation_score"]


@pytest.mark.asyncio
@pytest.mark.parametrize("severity", list(Severity))
async def test_accepted_report_earns_reputation_for_its_severity(
    client: AsyncClient,
    db_session: AsyncSession,
    test_user: User,
    program: Program,
    admin_auth_headers: dict[str,
                             str],
    severity: Severity,
):
    """
    The final severity counts, and the submitted one only until there is a final one
    """
    report = await ReportFactory.create(
        db_session,
        program,
        test_user,
        status = ReportStatus.ACCEPTED,
        severity_submitted = severity,
    )
    submitted = await reputation(client, test_user, admin_auth_headers)

    report.severity_submitted = Severity.MEDIUM
    report.severity_final = severity
    await db_session.flush()
    final = await reputation(client, test_user, admin_auth_headers)

    assert submitted == POINTS[severity]
    assert final == POINTS[severity]


@pytest.mark.asyncio
async def test_reputation_follows_the_reports(
    client: AsyncClient,
    db_session: AsyncSession,
    test_user: User,
    owner: User,
    program: Program,
    admin_auth_headers: dict[str,
                             str],
):
    """
    A report counts once however far it gets, and not at all if it ends up rejected
    """
    await ReportFactory.create(
        db_session,
        program,
        test_user,
        status = ReportStatus.RESOLVED,
        severity_submitted = Severity.LOW,
    )
    report = await ReportFactory.create(
        db_session,
        program,
        test_user,
        severity_submitted = Severity.HIGH,
    )

    scores = {}
    for status in ("triaging", "accepted", "resolved", "disclosed", "duplicate"):
        report.move_to(ReportStatus(status))
        await db_session.flush()
        scores[status] = await reputation(client, test_user, admin_auth_headers)

    assert scores == {
        "triaging": 5,
        "accepted": 25,
        "resolved": 25,
        "disclosed": 25,
        "duplicate": 5,
    }
    assert await reputation(client, owner, admin_auth_headers) == 0


@pytest.mark.asyncio
async def test_only_the_program_owner_can_triage(
    client: AsyncClient,
    db_session: AsyncSession,
    test_user: User,
    program: Program,
):
    """
    A researcher cannot accept their own report
    """
    report: Report = await ReportFactory.create(db_session, program, test_user)

    response = await triage(client, test_user, report.id, status = "triaging")

    assert response.status_code == 403
