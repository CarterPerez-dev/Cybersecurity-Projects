"""
ⒸAngelaMos | 2025
service.py

Business logic for reports, triage and comments

Only the researcher and the owner of the program can open a report,
admins get the same 404 as strangers. The researcher edits the text
while the report is open. The owner triages it along the workflow in
Report.py and can write notes that the researcher never sees.

Key exports:
  ReportService - submitting, reading, triage, comments and statistics

Connects to:
  repository.py - queries for reports and comments
  program/repository.py - loads and locks the program of a report
  exceptions.py - the errors that a refused request gets
  dependencies.py - creates the service for a route
"""

from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession

from config import COMMENTS_PER_PAGE, ReportStatus
from core.exceptions import (
    CannotSubmitToOwnProgram,
    InvalidStatusTransition,
    NotAnOriginalReport,
    NotProgramOwner,
    NotReportOwner,
    ProgramNotActive,
    ProgramNotFound,
    ReportNotFound,
)
from program.repository import ProgramRepository
from user.User import User
from .schemas import (
    CommentCreate,
    CommentListResponse,
    CommentResponse,
    ReportCreate,
    ReportDetailResponse,
    ReportListResponse,
    ReportResponse,
    ReportStatsResponse,
    ReportSummaryResponse,
    ReportTriageUpdate,
    ReportUpdate,
)
from .repository import (
    CommentRepository,
    ReportRepository,
)


class ReportService:
    """
    Business logic for report operations
    """
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def submit_report(
        self,
        user: User,
        report_data: ReportCreate,
    ) -> ReportResponse:
        """
        Submit a new vulnerability report
        """
        program = await ProgramRepository.get_by_id(
            self.session,
            report_data.program_id
        )
        if not program or not program.is_visible_to(user):
            raise ProgramNotFound(str(report_data.program_id))

        if not program.is_active:
            raise ProgramNotActive()

        if program.company_id == user.id:
            raise CannotSubmitToOwnProgram()

        report = await ReportRepository.create(
            self.session,
            program_id = report_data.program_id,
            researcher_id = user.id,
            title = report_data.title,
            description = report_data.description,
            steps_to_reproduce = report_data.steps_to_reproduce,
            impact = report_data.impact,
            severity_submitted = report_data.severity_submitted,
        )
        return ReportResponse.model_validate(report)

    async def get_report(
        self,
        user: User,
        report_id: UUID,
    ) -> ReportDetailResponse:
        """
        Get report by ID with details
        """
        report = await ReportRepository.get_by_id_with_details(self.session, report_id)
        if not report:
            raise ReportNotFound(str(report_id))

        program = await ProgramRepository.get_by_id(self.session, report.program_id)

        is_researcher = report.researcher_id == user.id
        is_program_owner = program and program.company_id == user.id

        if not is_researcher and not is_program_owner:
            raise ReportNotFound(str(report_id))

        return ReportDetailResponse.model_validate(report)

    async def list_my_reports(
        self,
        user: User,
        page: int,
        size: int,
    ) -> ReportListResponse:
        """
        List reports submitted by current user
        """
        skip = (page - 1) * size
        reports = await ReportRepository.get_by_researcher(
            self.session,
            researcher_id = user.id,
            skip = skip,
            limit = size,
        )
        total = await ReportRepository.count_by_researcher(self.session, user.id)
        return ReportListResponse(
            items = [ReportSummaryResponse.model_validate(r) for r in reports],
            total = total,
            page = page,
            size = size,
        )

    async def list_program_reports(
        self,
        user: User,
        program_id: UUID,
        page: int,
        size: int,
        status_filter: ReportStatus | None = None,
    ) -> ReportListResponse:
        """
        List reports for a program (program owner only)
        """
        program = await ProgramRepository.get_by_id(self.session, program_id)
        if not program:
            raise ProgramNotFound(str(program_id))

        if program.company_id != user.id:
            raise NotProgramOwner()

        skip = (page - 1) * size
        reports = await ReportRepository.get_by_program(
            self.session,
            program_id = program_id,
            skip = skip,
            limit = size,
            status_filter = status_filter,
        )
        total = await ReportRepository.count_by_program(
            self.session,
            program_id,
            status_filter
        )
        return ReportListResponse(
            items = [ReportSummaryResponse.model_validate(r) for r in reports],
            total = total,
            page = page,
            size = size,
        )

    async def list_inbox(
        self,
        user: User,
        page: int,
        size: int,
    ) -> ReportListResponse:
        """
        List all reports across user's programs
        """
        skip = (page - 1) * size
        reports = await ReportRepository.get_inbox_for_company(
            self.session,
            company_id = user.id,
            skip = skip,
            limit = size,
        )
        total = await ReportRepository.count_inbox_for_company(self.session, user.id)
        return ReportListResponse(
            items = [ReportSummaryResponse.model_validate(r) for r in reports],
            total = total,
            page = page,
            size = size,
        )

    async def update_report(
        self,
        user: User,
        report_id: UUID,
        report_data: ReportUpdate,
    ) -> ReportResponse:
        """
        Update report (researcher only, only if still open)
        """
        report = await ReportRepository.lock(self.session, report_id)
        if not report:
            raise ReportNotFound(str(report_id))

        if report.researcher_id != user.id:
            raise NotReportOwner()

        if not report.is_open:
            raise ReportNotFound(str(report_id))

        update_dict = report_data.model_dump(exclude_unset = True)
        updated = await ReportRepository.update(
            self.session,
            report,
            **update_dict,
        )
        return ReportResponse.model_validate(updated)

    async def triage_report(
        self,
        user: User,
        report_id: UUID,
        triage_data: ReportTriageUpdate,
    ) -> ReportResponse:
        """
        Triage a report (program owner only)

        The program is locked too, because a rule about duplicates concerns two of its
        reports. Lock it first, a deletion takes the program before its reports as well
        """
        report = await ReportRepository.get_by_id(self.session, report_id)
        if not report:
            raise ReportNotFound(str(report_id))

        program = await ProgramRepository.lock(self.session, report.program_id)
        report = await ReportRepository.lock(self.session, report_id)
        if not program or not report:
            raise ReportNotFound(str(report_id))

        if program.company_id != user.id:
            raise NotProgramOwner()

        update_dict = triage_data.model_dump(exclude_unset = True)

        new_status = update_dict.pop("status", None)
        if new_status is not None:
            if not report.can_move_to(new_status):
                raise InvalidStatusTransition(report.status, new_status)
            report.move_to(new_status)

        if triage_data.duplicate_of_id is not None:
            original = await ReportRepository.get_by_id(
                self.session,
                triage_data.duplicate_of_id
            )
            if original is None or not report.can_duplicate(original):
                raise NotAnOriginalReport()

        updated = await ReportRepository.update(
            self.session,
            report,
            **update_dict,
        )
        return ReportResponse.model_validate(updated)

    async def add_comment(
        self,
        user: User,
        report_id: UUID,
        comment_data: CommentCreate,
    ) -> CommentResponse:
        """
        Add comment to a report
        """
        report = await ReportRepository.get_by_id(self.session, report_id)
        if not report:
            raise ReportNotFound(str(report_id))

        program = await ProgramRepository.get_by_id(self.session, report.program_id)

        is_researcher = report.researcher_id == user.id
        is_program_owner = program and program.company_id == user.id

        if not is_researcher and not is_program_owner:
            raise ReportNotFound(str(report_id))

        if comment_data.is_internal and not is_program_owner:
            comment_data.is_internal = False

        comment = await CommentRepository.create(
            self.session,
            report_id = report_id,
            author_id = user.id,
            content = comment_data.content,
            is_internal = comment_data.is_internal,
        )
        return CommentResponse.model_validate(comment)

    async def list_comments(
        self,
        user: User,
        report_id: UUID,
        page: int,
    ) -> CommentListResponse:
        """
        List comments for a report, newest first
        """
        report = await ReportRepository.get_by_id(self.session, report_id)
        if not report:
            raise ReportNotFound(str(report_id))

        program = await ProgramRepository.get_by_id(self.session, report.program_id)

        is_researcher = report.researcher_id == user.id
        is_program_owner = bool(program and program.company_id == user.id)

        if not is_researcher and not is_program_owner:
            raise ReportNotFound(str(report_id))

        comments = await CommentRepository.get_by_report(
            self.session,
            report_id,
            include_internal = is_program_owner,
            skip = (page - 1) * COMMENTS_PER_PAGE,
            limit = COMMENTS_PER_PAGE,
        )
        total = await CommentRepository.count_by_report(
            self.session,
            report_id,
            include_internal = is_program_owner,
        )
        return CommentListResponse(
            items = [CommentResponse.model_validate(c) for c in comments],
            total = total,
            page = page,
            size = COMMENTS_PER_PAGE,
        )

    async def get_my_stats(
        self,
        user: User,
    ) -> ReportStatsResponse:
        """
        Get current user's report statistics
        """
        stats = await ReportRepository.get_researcher_stats(self.session, user.id)
        return ReportStatsResponse(**stats)
