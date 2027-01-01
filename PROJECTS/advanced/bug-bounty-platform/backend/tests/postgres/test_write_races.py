"""
©AngelaMos | 2026
test_write_races.py

Tests for writes when two requests overlap

overlap starts the second operation before the first one is committed, so
the second one still reads the old state. It then has to wait and act on
the new one, or end in a ConflictError that says to try again.

Tests:
  Sign-ups, slugs, deletions and deadlocks end in a conflict, bugs do not
  Reward tiers, assets, triage and edits wait for the first one to finish
  Two reports cannot duplicate, and two admins cannot demote each other

Connects to:
  service.py of program, report, admin and user - the services under test
  database.py - sessionmanager raises the ConflictError
  conftest.py, postgres/conftest.py - factories, finish_or_block
"""

import asyncio
from typing import Any
from collections.abc import Awaitable, Callable

import pytest
from httpx import (
    ASGITransport,
    AsyncClient,
)
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncSession

from admin.schemas import AdminReportUpdate
from admin.service import AdminService
from config import PROGRAM_ASSETS_MAX, ReportStatus, Severity, UserRole
from conftest import ProgramFactory, ReportFactory, UserFactory
from core.database import sessionmanager
from core.exceptions import (
    ConflictError,
    InvalidStatusTransition,
    NotAnOriginalReport,
    ReportClosed,
    ReportNotFound,
    TooManyAssets,
)
from factory import create_app
from program.Asset import Asset
from program.Program import Program
from program.repository import ProgramRepository
from program.schemas import (
    AssetCreate,
    ProgramCreate,
    ProgramUpdate,
    RewardTierCreate,
)
from program.service import ProgramService
from report.Report import Report
from report.schemas import ReportCreate, ReportTriageUpdate, ReportUpdate
from report.service import ReportService
from user.repository import UserRepository
from user.schemas import UserUpdateAdmin
from user.service import UserService
from user.User import User
from .conftest import finish_or_block


URL_USERS = "/v1/users"

PARALLEL_REQUESTS = 6

BUGS = {
    "not null": "INSERT INTO users (id) VALUES (gen_random_uuid())",
    "check": "UPDATE users SET email = upper(email)",
}

Operation = Callable[[AsyncSession], Awaitable[Any]]


async def run(operation: Operation) -> Any:
    """
    Carry out an operation in a transaction of its own
    """
    async with sessionmanager.session() as session:
        return await operation(session)


async def overlap(
    first: Operation,
    second: Operation,
    connection: AsyncConnection,
) -> Any:
    """
    Start the second operation before the first one is committed
    """
    async with sessionmanager.session() as session:
        await first(session)
        attempt = asyncio.create_task(run(second))
        await finish_or_block(attempt, connection)
    return await attempt


@pytest.fixture
async def owner(app_database: None) -> User:
    """
    User who owns the program under test
    """
    return await run(UserFactory.create)


@pytest.fixture
async def researcher(app_database: None) -> User:
    """
    User who sends reports to the program under test
    """
    return await run(UserFactory.create)


@pytest.fixture
async def program(owner: User) -> Program:
    """
    Program that accepts reports
    """
    return await run(lambda session: ProgramFactory.create(session, owner))


@pytest.fixture
def submit(program: Program, researcher: User) -> Callable[..., Awaitable[Report]]:
    """
    Store a report to the program with the given status
    """
    async def store(status: ReportStatus = ReportStatus.NEW) -> Report:
        return await run(
            lambda session: ReportFactory.create(
                session,
                program,
                researcher,
                status = status,)
        )

    return store


def triage(owner: User, report: Report, **changes: Any) -> Operation:
    """
    Triage update by the owner of the program
    """
    data = ReportTriageUpdate(**changes)
    return lambda session: ReportService(session).triage_report(owner, report.id, data)


@pytest.mark.asyncio
async def test_simultaneous_sign_ups_create_one_account(app_database: None):
    """
    All of them find the address free, and the ones that come too late get a 409
    """
    async with AsyncClient(
            transport = ASGITransport(app = create_app()),
            base_url = "http://test",
    ) as client:
        responses = await asyncio.gather(
            *[
                client.post(
                    URL_USERS,
                    json = {
                        "email": "same@example.com",
                        "password": "ValidPass123"
                    },
                ) for _ in range(PARALLEL_REQUESTS)
            ]
        )

    codes = sorted(response.status_code for response in responses)
    assert codes == [201] + [409] * (PARALLEL_REQUESTS - 1)


@pytest.mark.asyncio
async def test_slug_goes_to_the_first_of_two_programs(
    owner: User,
    connection: AsyncConnection,
):
    """
    A slug that is taken while it is being checked is a conflict
    """
    def create(name: str) -> Operation:
        data = ProgramCreate(name = name, slug = "acme")
        return lambda session: ProgramService(session).create_program(owner, data)

    with pytest.raises(ConflictError):
        await overlap(create("First"), create("Second"), connection)

    names = await connection.scalars(text("SELECT name FROM programs"))
    assert names.all() == ["First"]


@pytest.mark.asyncio
async def test_change_to_a_program_that_is_being_deleted_is_a_conflict(
    owner: User,
    program: Program,
    connection: AsyncConnection,
):
    """
    The program is still there when it is looked up and gone when the change is stored
    """
    change = ProgramUpdate(name = "New name")

    with pytest.raises(ConflictError):
        await overlap(
            lambda session: ProgramService(session).delete_program(owner, program.id),
            lambda session: ProgramService(session).update_program(
                owner,
                program.id,
                change,),
            connection,
        )


@pytest.mark.asyncio
async def test_edit_that_changes_nothing_cannot_conflict(owner: User, program: Program):
    """
    The edit page sends an empty change if nothing was typed, and nothing is lost by it
    """
    async with sessionmanager.session() as session:
        loaded = await ProgramRepository.get_by_id(session, program.id)
        await run(lambda other: ProgramService(other).delete_program(owner, program.id))

        unchanged = await ProgramRepository.update(session, loaded, name = program.name)

    assert unchanged.name == program.name


@pytest.mark.asyncio
async def test_report_to_a_program_that_is_being_deleted_is_a_conflict(
    owner: User,
    researcher: User,
    program: Program,
    connection: AsyncConnection,
):
    """
    The program is still there when it is looked up and gone when the report is stored
    """
    report = ReportCreate(
        program_id = program.id,
        title = "Stored XSS",
        description = "The comment field is not escaped",
    )

    with pytest.raises(ConflictError):
        await overlap(
            lambda session: ProgramService(session).delete_program(owner, program.id),
            lambda session: ReportService(session).submit_report(researcher, report),
            connection,
        )


@pytest.mark.asyncio
async def test_one_of_two_requests_that_wait_for_each_other_can_try_again(
    owner: User,
    researcher: User,
):
    """
    PostgreSQL ends one of the two, and the other one gets through
    """
    both_hold_a_lock = asyncio.Barrier(2)

    def lock(first: User, second: User) -> Operation:
        async def operation(session: AsyncSession) -> None:
            await UserRepository.lock(session, first.id)
            await both_hold_a_lock.wait()
            await UserRepository.lock(session, second.id)

        return operation

    results = await asyncio.gather(
        run(lock(owner,
                 researcher)),
        run(lock(researcher,
                 owner)),
        return_exceptions = True,
    )

    assert {type(result) for result in results} == {ConflictError, type(None)}


@pytest.mark.asyncio
@pytest.mark.parametrize("statement", BUGS.values(), ids = BUGS)
async def test_other_violations_are_not_taken_for_a_conflict(
    owner: User,
    statement: str,
):
    """
    Trying again does not help against a bug, and a 409 would keep it out of the log
    """
    with pytest.raises(IntegrityError):
        await run(lambda session: session.execute(text(statement)))


@pytest.mark.asyncio
async def test_last_of_two_simultaneous_reward_saves_wins(
    owner: User,
    program: Program,
    connection: AsyncConnection,
):
    """
    The second save waits for the first one and replaces its tiers
    """
    def save(*severities: Severity) -> Operation:
        tiers = [RewardTierCreate(severity = severity) for severity in severities]
        return lambda session: ProgramService(session).set_reward_tiers(
            owner,
            program.id,
            tiers,)

    await overlap(
        save(Severity.CRITICAL,
             Severity.HIGH),
        save(Severity.HIGH,
             Severity.LOW),
        connection,
    )

    stored = await connection.scalars(text("SELECT severity::text FROM reward_tiers"))
    assert sorted(stored.all()) == ["high", "low"]


@pytest.mark.asyncio
async def test_two_simultaneous_assets_do_not_both_get_the_last_place(
    owner: User,
    program: Program,
    connection: AsyncConnection,
):
    """
    The second one waits until the first one is counted
    """
    async def fill_all_places_but_one(session: AsyncSession) -> None:
        session.add_all(
            Asset(program_id = program.id,
                  identifier = f"{number}.example.com")
            for number in range(PROGRAM_ASSETS_MAX - 1)
        )

    def add(identifier: str) -> Operation:
        data = AssetCreate(identifier = identifier)
        return lambda session: ProgramService(session).add_asset(
            owner,
            program.id,
            data,)

    await run(fill_all_places_but_one)

    with pytest.raises(TooManyAssets):
        await overlap(add("first.example"), add("second.example"), connection)

    stored = await connection.scalar(text("SELECT count(*) FROM assets"))
    assert stored == PROGRAM_ASSETS_MAX


@pytest.mark.asyncio
async def test_second_of_two_simultaneous_triage_steps_follows_the_first(
    owner: User,
    submit: Callable[...,
                     Awaitable[Report]],
    connection: AsyncConnection,
):
    """
    A report that is being accepted cannot be closed as not applicable any more
    """
    report = await submit(ReportStatus.TRIAGING)

    with pytest.raises(InvalidStatusTransition):
        await overlap(
            triage(owner,
                   report,
                   status = ReportStatus.ACCEPTED),
            triage(owner,
                   report,
                   status = ReportStatus.NOT_APPLICABLE),
            connection,
        )

    stored = await connection.scalar(text("SELECT status::text FROM reports"))
    assert stored == "accepted"


@pytest.mark.asyncio
async def test_report_that_is_being_closed_cannot_be_edited(
    owner: User,
    researcher: User,
    submit: Callable[...,
                     Awaitable[Report]],
    connection: AsyncConnection,
):
    """
    The text the company accepts is the text that stays
    """
    report = await submit(ReportStatus.TRIAGING)
    change = ReportUpdate(title = "Something else")

    with pytest.raises(ReportClosed):
        await overlap(
            triage(owner,
                   report,
                   status = ReportStatus.ACCEPTED),
            lambda session: ReportService(session).update_report(
                researcher,
                report.id,
                change,),
            connection,
        )

    assert await connection.scalar(text("SELECT title FROM reports")) == report.title


@pytest.mark.asyncio
async def test_two_reports_cannot_become_duplicates_of_each_other(
    owner: User,
    submit: Callable[...,
                     Awaitable[Report]],
    connection: AsyncConnection,
):
    """
    Each of them is still an original when the other one is looked up
    """
    first, second = await submit(), await submit()

    with pytest.raises(NotAnOriginalReport):
        await overlap(
            triage(owner,
                   first,
                   duplicate_of_id = second.id),
            triage(owner,
                   second,
                   duplicate_of_id = first.id),
            connection,
        )

    links = await connection.execute(
        text("SELECT id FROM reports WHERE duplicate_of_id IS NOT NULL")
    )
    assert links.scalars().all() == [first.id]


@pytest.mark.asyncio
async def test_report_that_is_being_deleted_cannot_be_triaged(
    owner: User,
    program: Program,
    submit: Callable[...,
                     Awaitable[Report]],
    connection: AsyncConnection,
):
    """
    The answer is the one that every later request gets
    """
    report = await submit()

    with pytest.raises(ReportNotFound):
        await overlap(
            lambda session: ProgramService(session).delete_program(owner, program.id),
            triage(owner,
                   report,
                   status = ReportStatus.TRIAGING),
            connection,
        )


@pytest.mark.asyncio
async def test_admin_override_starts_from_the_status_the_company_has_just_set(
    owner: User,
    submit: Callable[...,
                     Awaitable[Report]],
    connection: AsyncConnection,
):
    """
    A report that is reopened while it is being resolved does not keep the time of that
    """
    report = await submit(ReportStatus.ACCEPTED)
    override = AdminReportUpdate(status = ReportStatus.NEW)

    await overlap(
        triage(owner,
               report,
               status = ReportStatus.RESOLVED),
        lambda session: AdminService(session).update_report(report.id, override),
        connection,
    )

    stored = await connection.execute(
        text("SELECT status::text, resolved_at FROM reports")
    )
    assert stored.one() == ("new", None)


@pytest.mark.asyncio
async def test_two_admins_cannot_demote_each_other(
    app_database: None,
    connection: AsyncConnection,
):
    """
    Each of them is still there when the other one is checked
    """
    def demote(admin: User) -> Operation:
        change = UserUpdateAdmin(role = UserRole.USER)
        return lambda session: UserService(session).admin_update_user(admin.id, change)

    admins = [
        await run(lambda session: UserFactory.create(session, role = UserRole.ADMIN))
        for _ in range(2)
    ]

    with pytest.raises(ConflictError):
        await overlap(demote(admins[0]), demote(admins[1]), connection)

    left = await connection.scalars(text("SELECT id FROM users WHERE role = 'admin'"))
    assert left.all() == [admins[1].id]
