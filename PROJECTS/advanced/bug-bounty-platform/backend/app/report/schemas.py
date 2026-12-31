"""
ⒸAngelaMos | 2025
schemas.py

Requests and responses for reports and comments

The researcher changes the text with ReportUpdate, the company decides
with ReportTriageUpdate, and no field is in both. Bounties are in cents.
Lists come without the long texts of a report.

Key exports:
  ReportCreate, ReportUpdate, ReportTriageUpdate, CommentCreate - requests
  ReportDetailResponse, ReportListResponse, CommentListResponse - responses
  ReportStatsResponse - earnings and reputation of a researcher

Connects to:
  base_schema.py, field_types.py - shared rules and types
  routes.py, service.py - take and return them
"""

from uuid import UUID
from datetime import datetime
from decimal import Decimal

from pydantic import Field, field_validator

from config import (
    COMMENT_MAX_LENGTH,
    CWE_ID_MAX_LENGTH,
    REPORT_DESCRIPTION_MAX_LENGTH,
    REPORT_IMPACT_MAX_LENGTH,
    REPORT_STEPS_MAX_LENGTH,
    REPORT_TITLE_MAX_LENGTH,
    ReportStatus,
    Severity,
)
from core.base_schema import (
    BaseSchema,
    BaseResponseSchema,
)
from core.field_types import Cents, require_value


class ReportCreate(BaseSchema):
    """
    Schema for submitting a vulnerability report
    """
    program_id: UUID
    title: str = Field(min_length = 1, max_length = REPORT_TITLE_MAX_LENGTH)
    description: str = Field(min_length = 1, max_length = REPORT_DESCRIPTION_MAX_LENGTH)
    steps_to_reproduce: str | None = Field(
        default = None,
        max_length = REPORT_STEPS_MAX_LENGTH
    )
    impact: str | None = Field(default = None, max_length = REPORT_IMPACT_MAX_LENGTH)
    severity_submitted: Severity = Severity.MEDIUM


class ReportUpdate(BaseSchema):
    """
    Schema for researcher updating their report
    """
    title: str | None = Field(
        default = None,
        min_length = 1,
        max_length = REPORT_TITLE_MAX_LENGTH
    )
    description: str | None = Field(
        default = None,
        min_length = 1,
        max_length = REPORT_DESCRIPTION_MAX_LENGTH
    )
    steps_to_reproduce: str | None = Field(
        default = None,
        max_length = REPORT_STEPS_MAX_LENGTH
    )
    impact: str | None = Field(default = None, max_length = REPORT_IMPACT_MAX_LENGTH)
    severity_submitted: Severity | None = None

    refuse_null = field_validator(
        "title",
        "description",
        "severity_submitted",
    )(require_value)


class ReportTriageUpdate(BaseSchema):
    """
    Schema for company triaging a report
    """
    status: ReportStatus | None = None
    severity_final: Severity | None = None
    cvss_score: Decimal | None = Field(default = None, ge = 0, le = 10)
    cwe_id: str | None = Field(default = None, max_length = CWE_ID_MAX_LENGTH)
    bounty_amount: Cents | None = None
    duplicate_of_id: UUID | None = None

    refuse_null = field_validator("status")(require_value)


class ReportSummaryResponse(BaseResponseSchema):
    """
    Schema for a report in a list, without its long texts
    """
    program_id: UUID
    researcher_id: UUID
    title: str
    severity_submitted: Severity
    severity_final: Severity | None
    status: ReportStatus
    cvss_score: Decimal | None
    cwe_id: str | None
    bounty_amount: int | None
    duplicate_of_id: UUID | None
    triaged_at: datetime | None
    resolved_at: datetime | None
    disclosed_at: datetime | None


class ReportResponse(ReportSummaryResponse):
    """
    Schema for report API responses
    """
    description: str
    steps_to_reproduce: str | None
    impact: str | None


class ReportListResponse(BaseSchema):
    """
    Schema for paginated report list
    """
    items: list[ReportSummaryResponse]
    total: int
    page: int
    size: int


class CommentCreate(BaseSchema):
    """
    Schema for adding a comment to a report
    """
    content: str = Field(min_length = 1, max_length = COMMENT_MAX_LENGTH)
    is_internal: bool = False


class CommentResponse(BaseResponseSchema):
    """
    Schema for comment API responses
    """
    report_id: UUID
    author_id: UUID
    content: str
    is_internal: bool


class CommentListResponse(BaseSchema):
    """
    Schema for paginated comment list
    """
    items: list[CommentResponse]
    total: int
    page: int
    size: int


class AttachmentResponse(BaseResponseSchema):
    """
    Schema for attachment API responses
    """
    report_id: UUID
    comment_id: UUID | None
    filename: str
    mime_type: str
    size_bytes: int


class ReportDetailResponse(ReportResponse):
    """
    Schema for report detail with attachments
    """
    attachments: list[AttachmentResponse]


class ReportStatsResponse(BaseSchema):
    """
    Schema for researcher stats
    """
    total_reports: int
    accepted_reports: int
    total_earned: int
    reputation_score: int
