"""
©AngelaMos | 2026
test_deletion.py

Tests that a deletion takes along everything that depends on the row

The app deletes one row, and ON DELETE CASCADE in the database does the
rest. SQLite ignores that until a connection turns foreign keys on, which
conftest.py does.

Tests:
  The owner and an admin can delete a program with up to three reports
  An admin can delete a researcher, or the owner of a program
  No table below a deleted owner keeps a row

Connects to:
  program/routes.py, admin/routes.py - the routes that delete
  Program.py, Report.py and five more models - counted afterwards
  conftest.py - factories, bearer and the foreign keys
"""

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from auth.RefreshToken import RefreshToken
from config import AssetType, ReportStatus, Severity
from conftest import (
    ProgramFactory,
    RefreshTokenFactory,
    ReportFactory,
    UserFactory,
    bearer,
)
from core.Base import Base
from program.Asset import Asset
from program.Program import Program
from program.RewardTier import RewardTier
from report.Attachment import Attachment
from report.Comment import Comment
from report.Report import Report
from user.User import User


URL_PROGRAMS = "/v1/programs"
URL_ADMIN_PROGRAMS = "/v1/admin/programs"
URL_ADMIN_USERS = "/v1/admin/users"

REPORT_COUNTS = [0, 1, 2, 3]


async def count(session: AsyncSession, model: type[Base]) -> int:
    """
    Number of stored rows of a model
    """
    result = await session.execute(select(func.count()).select_from(model))
    return result.scalar_one()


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


@pytest.mark.asyncio
@pytest.mark.parametrize("reports", REPORT_COUNTS)
async def test_owner_can_delete_a_program_with_reports(
    client: AsyncClient,
    db_session: AsyncSession,
    test_user: User,
    owner: User,
    program: Program,
    reports: int,
):
    """
    The number of reports makes no difference
    """
    for _ in range(reports):
        await ReportFactory.create(db_session, program, test_user)

    response = await client.delete(
        f"{URL_PROGRAMS}/{program.id}",
        headers = bearer(owner),
    )

    assert response.status_code == 204
    assert await count(db_session, Program) == 0
    assert await count(db_session, Report) == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("reports", REPORT_COUNTS)
async def test_admin_can_delete_a_program_with_reports(
    client: AsyncClient,
    db_session: AsyncSession,
    test_user: User,
    program: Program,
    admin_auth_headers: dict[str,
                             str],
    reports: int,
):
    """
    Moderation can remove a program whatever researchers sent to it
    """
    for _ in range(reports):
        await ReportFactory.create(db_session, program, test_user)

    response = await client.delete(
        f"{URL_ADMIN_PROGRAMS}/{program.id}",
        headers = admin_auth_headers,
    )

    assert response.status_code == 204
    assert await count(db_session, Program) == 0
    assert await count(db_session, Report) == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("reports", REPORT_COUNTS)
async def test_admin_can_delete_a_researcher_with_reports(
    client: AsyncClient,
    db_session: AsyncSession,
    test_user: User,
    program: Program,
    admin_auth_headers: dict[str,
                             str],
    reports: int,
):
    """
    An account that filed many reports can still be removed
    """
    for _ in range(reports):
        await ReportFactory.create(db_session, program, test_user)

    response = await client.delete(
        f"{URL_ADMIN_USERS}/{test_user.id}",
        headers = admin_auth_headers,
    )

    assert response.status_code == 204
    assert await count(db_session, Report) == 0
    assert await count(db_session, Program) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("reports", REPORT_COUNTS)
async def test_admin_can_delete_the_owner_of_a_program_with_reports(
    client: AsyncClient,
    db_session: AsyncSession,
    test_user: User,
    owner: User,
    program: Program,
    admin_auth_headers: dict[str,
                             str],
    reports: int,
):
    """
    Removing a company removes its programs and what was reported to them
    """
    for _ in range(reports):
        await ReportFactory.create(db_session, program, test_user)

    response = await client.delete(
        f"{URL_ADMIN_USERS}/{owner.id}",
        headers = admin_auth_headers,
    )

    assert response.status_code == 204
    assert await count(db_session, Program) == 0
    assert await count(db_session, Report) == 0


@pytest.mark.asyncio
async def test_deleting_an_owner_leaves_nothing_of_the_program_behind(
    client: AsyncClient,
    db_session: AsyncSession,
    test_user: User,
    owner: User,
    program: Program,
    admin_auth_headers: dict[str,
                             str],
):
    """
    Every table below a user is emptied, even with reports that refer to each other
    """
    await RefreshTokenFactory.create(db_session, owner)
    original = await ReportFactory.create(db_session, program, test_user)
    await ReportFactory.create(
        db_session,
        program,
        test_user,
        status = ReportStatus.DUPLICATE,
        duplicate_of_id = original.id,
    )
    comment = Comment(
        report_id = original.id,
        author_id = owner.id,
        content = "We are looking into it",
    )
    db_session.add(comment)
    await db_session.flush()
    db_session.add_all(
        [
            Asset(
                program_id = program.id,
                asset_type = AssetType.DOMAIN,
                identifier = "example.com",
            ),
            RewardTier(program_id = program.id,
                       severity = Severity.HIGH),
            Attachment(
                report_id = original.id,
                comment_id = comment.id,
                filename = "proof.png",
                storage_path = "reports/proof.png",
                mime_type = "image/png",
                size_bytes = 1024,
            ),
        ]
    )
    await db_session.flush()

    response = await client.delete(
        f"{URL_ADMIN_USERS}/{owner.id}",
        headers = admin_auth_headers,
    )

    assert response.status_code == 204
    for model in (
            RefreshToken,
            Program,
            Asset,
            RewardTier,
            Report,
            Comment,
            Attachment,
    ):
        assert await count(db_session, model) == 0
