"""
ⒸAngelaMos | 2025
Report.py

Database model of a vulnerability report, with its workflow

NEXT_STATUSES holds the steps that the company can take, and the
frontend has a copy of it in report.types.ts. move_to keeps the three
timestamps in line with the status. Bounties are in cents.

Key exports:
  Report - the model, with NEXT_STATUSES as its workflow
  ACCEPTED_STATUSES, REPUTATION_POINTS - what counts for earnings and score

Connects to:
  Program.py, User.py - the program it was sent to, and the researcher
  Comment.py, Attachment.py - deleted together with the report
  repository.py, service.py - query it and apply the workflow
  admin/repository.py - sums up bounties with ACCEPTED_STATUSES
"""

from __future__ import annotations

from datetime import UTC, datetime
from decimal import Decimal
from typing import TYPE_CHECKING
from uuid import UUID

from sqlalchemy import DateTime, ForeignKey, Numeric, String, Text
from sqlalchemy.orm import (
    Mapped,
    mapped_column,
    relationship,
)

from config import (
    CWE_ID_MAX_LENGTH,
    REPORT_TITLE_MAX_LENGTH,
    ReportStatus,
    SafeEnum,
    Severity,
)
from core.Base import (
    Base,
    TimestampMixin,
    UUIDMixin,
)

if TYPE_CHECKING:
    from program.Program import Program
    from report.Attachment import Attachment
    from report.Comment import Comment
    from user.User import User


NEXT_STATUSES = {
    ReportStatus.NEW: {ReportStatus.TRIAGING},
    ReportStatus.TRIAGING: {
        ReportStatus.NEEDS_MORE_INFO,
        ReportStatus.ACCEPTED,
        ReportStatus.DUPLICATE,
        ReportStatus.INFORMATIVE,
        ReportStatus.NOT_APPLICABLE,
    },
    ReportStatus.NEEDS_MORE_INFO: {ReportStatus.TRIAGING},
    ReportStatus.ACCEPTED: {ReportStatus.RESOLVED},
    ReportStatus.RESOLVED: {ReportStatus.DISCLOSED},
}

ACCEPTED_STATUSES = (
    ReportStatus.ACCEPTED,
    ReportStatus.RESOLVED,
    ReportStatus.DISCLOSED,
)

REPUTATION_POINTS = {
    Severity.CRITICAL: 40,
    Severity.HIGH: 20,
    Severity.MEDIUM: 10,
    Severity.LOW: 5,
    Severity.INFORMATIONAL: 1,
}


class Report(Base, UUIDMixin, TimestampMixin):
    """
    Vulnerability report submitted by a researcher
    """
    __tablename__ = "reports"

    program_id: Mapped[UUID] = mapped_column(
        ForeignKey("programs.id",
                   ondelete = "CASCADE"),
        index = True,
    )
    researcher_id: Mapped[UUID] = mapped_column(
        ForeignKey("users.id",
                   ondelete = "CASCADE"),
        index = True,
    )

    title: Mapped[str] = mapped_column(
        String(REPORT_TITLE_MAX_LENGTH),
    )
    description: Mapped[str] = mapped_column(Text)
    steps_to_reproduce: Mapped[str | None] = mapped_column(
        Text,
        default = None,
    )
    impact: Mapped[str | None] = mapped_column(
        Text,
        default = None,
    )

    severity_submitted: Mapped[Severity] = mapped_column(
        SafeEnum(Severity),
        default = Severity.MEDIUM,
    )
    severity_final: Mapped[Severity | None] = mapped_column(
        SafeEnum(Severity),
        default = None,
    )

    status: Mapped[ReportStatus] = mapped_column(
        SafeEnum(ReportStatus),
        default = ReportStatus.NEW,
        index = True,
    )

    cvss_score: Mapped[Decimal | None] = mapped_column(
        Numeric(precision = 3,
                scale = 1),
        default = None,
    )
    cwe_id: Mapped[str | None] = mapped_column(
        String(CWE_ID_MAX_LENGTH),
        default = None,
    )

    bounty_amount: Mapped[int | None] = mapped_column(default = None)

    duplicate_of_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("reports.id",
                   ondelete = "SET NULL"),
        default = None,
    )

    triaged_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone = True),
        default = None,
    )
    resolved_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone = True),
        default = None,
    )
    disclosed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone = True),
        default = None,
    )

    program: Mapped[Program] = relationship(
        back_populates = "reports",
        lazy = "raise",
    )
    researcher: Mapped[User] = relationship(
        back_populates = "reports",
        lazy = "raise",
    )

    comments: Mapped[list[Comment]] = relationship(
        back_populates = "report",
        cascade = "all, delete-orphan",
        passive_deletes = True,
        lazy = "raise",
    )
    attachments: Mapped[list[Attachment]] = relationship(
        back_populates = "report",
        cascade = "all, delete-orphan",
        passive_deletes = True,
        lazy = "raise",
    )

    duplicate_of: Mapped[Report | None] = relationship(
        remote_side = "Report.id",
        lazy = "raise",
    )

    def can_move_to(self, status: ReportStatus) -> bool:
        """
        Check if the workflow allows this status now, which includes keeping the current
        """
        return status == self.status or status in NEXT_STATUSES.get(self.status, set())

    def move_to(self, status: ReportStatus) -> None:
        """
        Set the status and the time each stage was reached

        Does not check the workflow, because admins can override it. A report that goes
        back loses the times of the stages it has left
        """
        if status == self.status:
            return

        now = datetime.now(UTC)
        self.status = status

        if status == ReportStatus.NEW:
            self.triaged_at = None
        elif status == ReportStatus.TRIAGING:
            self.triaged_at = self.triaged_at or now

        if status == ReportStatus.RESOLVED:
            self.resolved_at = self.resolved_at or now
        elif status != ReportStatus.DISCLOSED:
            self.resolved_at = None

        self.disclosed_at = now if status == ReportStatus.DISCLOSED else None

    @property
    def is_duplicate(self) -> bool:
        """
        Check if report repeats another one
        """
        return (
            self.status == ReportStatus.DUPLICATE or self.duplicate_of_id is not None
        )

    def can_duplicate(self, original: Report) -> bool:
        """
        Check if this report can be linked to another one as its duplicate

        An original that is a duplicate itself is refused, so links cannot form a circle
        """
        return (
            original.id != self.id and original.program_id == self.program_id
            and not original.is_duplicate
        )

    @property
    def is_open(self) -> bool:
        """
        Check if report is still open for action
        """
        return self.status in (
            ReportStatus.NEW,
            ReportStatus.TRIAGING,
            ReportStatus.NEEDS_MORE_INFO,
        )

    @property
    def is_closed(self) -> bool:
        """
        Check if the company has decided about the report, the opposite of is_open
        """
        return self.status in (
            ReportStatus.ACCEPTED,
            ReportStatus.DUPLICATE,
            ReportStatus.INFORMATIVE,
            ReportStatus.NOT_APPLICABLE,
            ReportStatus.RESOLVED,
            ReportStatus.DISCLOSED,
        )
