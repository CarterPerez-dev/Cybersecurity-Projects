"""
ⒸAngelaMos | 2025
Comment.py

Database model of a comment on a report

is_internal marks a note of the company that the researcher must not
see. The queries in repository.py leave such notes out unless a caller
asks for them.

Connects to:
  Report.py - the report it belongs to and is deleted with
  User.py - the author
  repository.py - CommentRepository loads and counts comments
"""

from __future__ import annotations

from typing import TYPE_CHECKING
from uuid import UUID

from sqlalchemy import ForeignKey, Text
from sqlalchemy.orm import (
    Mapped,
    mapped_column,
    relationship,
)

from core.Base import (
    Base,
    TimestampMixin,
    UUIDMixin,
)

if TYPE_CHECKING:
    from report.Report import Report
    from user.User import User


class Comment(Base, UUIDMixin, TimestampMixin):
    """
    Comment on a vulnerability report
    """
    __tablename__ = "comments"

    report_id: Mapped[UUID] = mapped_column(
        ForeignKey("reports.id",
                   ondelete = "CASCADE"),
        index = True,
    )
    author_id: Mapped[UUID] = mapped_column(
        ForeignKey("users.id",
                   ondelete = "CASCADE"),
        index = True,
    )

    content: Mapped[str] = mapped_column(Text)

    is_internal: Mapped[bool] = mapped_column(default = False)

    report: Mapped[Report] = relationship(
        back_populates = "comments",
        lazy = "raise",
    )
    author: Mapped[User] = relationship(lazy = "raise")
