"""
©AngelaMos | 2026
test_pagination.py

PostgreSQL can choose a different order for tied rows at each offset.
The pages of an unchanged list must include every row exactly once.

Connects to:
  admin/repository.py, program/repository.py, report/repository.py - the lists under test
  conftest.py - factories and a migrated database
"""

from datetime import UTC, datetime, timedelta

from admin.repository import AdminRepository
from conftest import ProgramFactory, ReportFactory, UserFactory
from core.database import sessionmanager
from program.repository import ProgramRepository
from report.repository import ReportRepository


async def test_pages_with_matching_creation_times(app_database: None) -> None:
    """
    Read six pages of programs and reports spread over three timestamps
    """
    async with sessionmanager.session() as session:
        owner = await UserFactory.create(session)
        researcher = await UserFactory.create(session)
        programs, reports = [], []
        start = datetime.now(UTC)
        for i in range(30):
            created = start + timedelta(seconds = i % 3)
            program = await ProgramFactory.create(session, owner, slug = f"test-{i}")
            program.created_at = created
            programs.append(program.id)
            report = await ReportFactory.create(
                session,
                program,
                researcher,
                created_at = created
            )
            reports.append(report.id)
        await session.flush()

        listed_programs, inbox, admin_reports = [], [], []
        for offset in range(0, 30, 5):
            page = await ProgramRepository.get_public_programs(
                session,
                skip = offset,
                limit = 5
            )
            listed_programs.extend(p.id for p in page)
            messages = await ReportRepository.get_inbox_for_company(
                session,
                owner.id,
                skip = offset,
                limit = 5
            )
            inbox.extend(r.id for r in messages)
            rows = await AdminRepository.get_all_reports(
                session,
                skip = offset,
                limit = 5
            )
            admin_reports.extend(row[0].id for row in rows)

        assert sorted(listed_programs) == sorted(programs)
        assert sorted(inbox) == sorted(reports)
        assert sorted(admin_reports) == sorted(reports)
