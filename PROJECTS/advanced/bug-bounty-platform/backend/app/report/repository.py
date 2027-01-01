"""
ⒸAngelaMos | 2025
repository.py

Queries for reports, comments and attachments

has_severity and reputation use the final severity, or the submitted one
until there is a final one. Reputation is calculated from the accepted
reports each time and stored nowhere. Lists of reports leave the long
texts in the database.

Key exports:
  ReportRepository, CommentRepository, AttachmentRepository - one per model
  has_severity, reputation - SQL expressions, shared with the admin lists

Connects to:
  Report.py, Comment.py, Attachment.py - the models
  base_repository.py - inherits the common queries
  service.py, admin/repository.py, admin/service.py - call them
"""

from typing import Any
from collections.abc import Sequence
from uuid import UUID

from sqlalchemy import (
    ColumnElement,
    case,
    func,
    select,
)
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import defer, selectinload
from sqlalchemy.orm.interfaces import ORMOption

from config import COMMENTS_PER_PAGE, ReportStatus, Severity
from core.base_repository import BaseRepository
from program.Program import Program
from .Report import (
    ACCEPTED_STATUSES,
    REPUTATION_POINTS,
    Report,
)
from .Comment import Comment
from .Attachment import Attachment


def has_severity(severity: Severity) -> ColumnElement[bool]:
    """
    Match reports by final severity, or by the submitted one until there is a final one
    """
    return func.coalesce(Report.severity_final, Report.severity_submitted) == severity


def reputation() -> ColumnElement[int]:
    """
    Sum of the points for all accepted reports in a group

    A stored score would have to be corrected each time a status or a severity changes
    """
    points = case(
        *[
            (has_severity(severity),
             value) for severity, value in REPUTATION_POINTS.items()
        ]
    )
    return func.coalesce(
        func.sum(points).filter(Report.status.in_(ACCEPTED_STATUSES)),
        0
    )


class ReportRepository(BaseRepository[Report]):
    """
    Repository for Report model database operations
    """
    model = Report

    @classmethod
    def summary(cls) -> list[ORMOption]:
        """
        Options for every list, which leave the long texts in the database
        """
        return [
            defer(Report.description,
                  raiseload = True),
            defer(Report.steps_to_reproduce,
                  raiseload = True),
            defer(Report.impact,
                  raiseload = True),
        ]

    @classmethod
    async def get_by_id_with_details(
        cls,
        session: AsyncSession,
        report_id: UUID,
    ) -> Report | None:
        """
        Get report by ID with attachments
        """
        result = await session.execute(
            select(Report).where(Report.id == report_id).options(
                selectinload(Report.attachments)
            )
        )
        return result.scalars().first()

    @classmethod
    async def get_by_researcher(
        cls,
        session: AsyncSession,
        researcher_id: UUID,
        skip: int = 0,
        limit: int = 20,
    ) -> Sequence[Report]:
        """
        Get reports by researcher
        """
        result = await session.execute(
            select(Report).options(*cls.summary()).where(
                Report.researcher_id == researcher_id
            ).order_by(Report.created_at.desc(),
                       Report.id.desc()).offset(skip).limit(limit)
        )
        return result.scalars().all()

    @classmethod
    async def count_by_researcher(
        cls,
        session: AsyncSession,
        researcher_id: UUID,
    ) -> int:
        """
        Count reports by researcher
        """
        result = await session.execute(
            select(func.count()
                   ).select_from(Report).where(Report.researcher_id == researcher_id)
        )
        return result.scalar_one()

    @classmethod
    async def get_by_program(
        cls,
        session: AsyncSession,
        program_id: UUID,
        skip: int = 0,
        limit: int = 20,
        status_filter: ReportStatus | None = None,
    ) -> Sequence[Report]:
        """
        Get reports for a program (inbox view)
        """
        query = select(Report).options(*cls.summary()
                                       ).where(Report.program_id == program_id)

        if status_filter:
            query = query.where(Report.status == status_filter)

        result = await session.execute(
            query.order_by(Report.created_at.desc(),
                           Report.id.desc()).offset(skip).limit(limit)
        )
        return result.scalars().all()

    @classmethod
    async def count_by_program(
        cls,
        session: AsyncSession,
        program_id: UUID,
        status_filter: ReportStatus | None = None,
    ) -> int:
        """
        Count reports for a program
        """
        query = (
            select(func.count()
                   ).select_from(Report).where(Report.program_id == program_id)
        )

        if status_filter:
            query = query.where(Report.status == status_filter)

        result = await session.execute(query)
        return result.scalar_one()

    @classmethod
    async def get_inbox_for_company(
        cls,
        session: AsyncSession,
        company_id: UUID,
        skip: int = 0,
        limit: int = 20,
    ) -> Sequence[Report]:
        """
        Get all reports across all programs owned by company
        """
        result = await session.execute(
            select(Report).join(Program,
                                Report.program_id == Program.id).where(
                                    Program.company_id == company_id
                                ).options(
                                    *cls.summary()
                                ).order_by(Report.created_at.desc(),
                                           Report.id.desc()).offset(skip).limit(limit)
        )
        return result.scalars().all()

    @classmethod
    async def count_inbox_for_company(
        cls,
        session: AsyncSession,
        company_id: UUID,
    ) -> int:
        """
        Count all reports for company's programs
        """
        result = await session.execute(
            select(func.count()
                   ).select_from(Report).join(Program,
                                              Report.program_id == Program.id).where(
                                                  Program.company_id == company_id
                                              )
        )
        return result.scalar_one()

    @classmethod
    async def get_researcher_stats(
        cls,
        session: AsyncSession,
        researcher_id: UUID,
    ) -> dict[str,
              Any]:
        """
        Get statistics for a researcher
        """
        is_accepted = Report.status.in_(ACCEPTED_STATUSES)
        earned = func.sum(Report.bounty_amount).filter(is_accepted)

        result = await session.execute(
            select(
                func.count().label("total_reports"),
                func.count().filter(is_accepted).label("accepted_reports"),
                func.coalesce(earned,
                              0).label("total_earned"),
                reputation().label("reputation_score"),
            ).where(Report.researcher_id == researcher_id)
        )
        return dict(result.mappings().one())


class CommentRepository(BaseRepository[Comment]):
    """
    Repository for Comment model database operations
    """
    model = Comment

    @classmethod
    async def get_by_report(
        cls,
        session: AsyncSession,
        report_id: UUID,
        include_internal: bool = False,
        skip: int = 0,
        limit: int = COMMENTS_PER_PAGE,
    ) -> Sequence[Comment]:
        """
        Get comments for a report
        """
        query = select(Comment).where(Comment.report_id == report_id)

        if not include_internal:
            query = query.where(Comment.is_internal == False)

        result = await session.execute(
            query.order_by(Comment.created_at.desc(),
                           Comment.id.desc()).offset(skip).limit(limit)
        )
        return result.scalars().all()

    @classmethod
    async def count_by_report(
        cls,
        session: AsyncSession,
        report_id: UUID,
        include_internal: bool = False,
    ) -> int:
        """
        Count comments for a report
        """
        query = (
            select(func.count()
                   ).select_from(Comment).where(Comment.report_id == report_id)
        )

        if not include_internal:
            query = query.where(Comment.is_internal == False)

        result = await session.execute(query)
        return result.scalar_one()


class AttachmentRepository(BaseRepository[Attachment]):
    """
    Repository for Attachment model database operations
    """
    model = Attachment

    @classmethod
    async def get_by_report(
        cls,
        session: AsyncSession,
        report_id: UUID,
    ) -> Sequence[Attachment]:
        """
        Get attachments for a report
        """
        result = await session.execute(
            select(Attachment).where(Attachment.report_id == report_id).order_by(
                Attachment.created_at.asc()
            )
        )
        return result.scalars().all()
