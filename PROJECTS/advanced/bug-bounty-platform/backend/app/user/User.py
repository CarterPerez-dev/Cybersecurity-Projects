"""
ⒸAngelaMos | 2025
User.py

Database model of an account

Researchers, companies and admins share one table. Every access token
carries the token_version of its user, so raising it ends all of them at
once. Refresh tokens carry none and have to be revoked together with it,
which end_all_sessions does.

Connects to:
  RefreshToken.py, Program.py, Report.py - deleted together with the account
  repository.py - queries for accounts
  auth/repository.py - end_all_sessions raises token_version
  core/dependencies.py - compares token_version and checks the role
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from sqlalchemy import CheckConstraint, String, Text
from sqlalchemy.orm import (
    Mapped,
    mapped_column,
    relationship,
)

from config import (
    COMPANY_NAME_MAX_LENGTH,
    EMAIL_MAX_LENGTH,
    FULL_NAME_MAX_LENGTH,
    PASSWORD_HASH_MAX_LENGTH,
    SafeEnum,
    UserRole,
    WEBSITE_MAX_LENGTH,
)
from core.Base import (
    Base,
    TimestampMixin,
    UUIDMixin,
)

if TYPE_CHECKING:
    from auth.RefreshToken import RefreshToken
    from program.Program import Program
    from report.Report import Report


class User(Base, UUIDMixin, TimestampMixin):
    """
    User account model supporting both researchers and companies
    """
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("email = lower(email)",
                        name = "email_lowercase"),
    )

    email: Mapped[str] = mapped_column(
        String(EMAIL_MAX_LENGTH),
        unique = True,
        index = True,
    )
    hashed_password: Mapped[str] = mapped_column(String(PASSWORD_HASH_MAX_LENGTH))

    full_name: Mapped[str | None] = mapped_column(
        String(FULL_NAME_MAX_LENGTH),
        default = None,
    )

    is_active: Mapped[bool] = mapped_column(default = True)
    is_verified: Mapped[bool] = mapped_column(default = False)

    role: Mapped[UserRole] = mapped_column(
        SafeEnum(UserRole,
                 unknown_value = UserRole.UNKNOWN),
        default = UserRole.USER,
    )

    token_version: Mapped[int] = mapped_column(default = 0)

    company_name: Mapped[str | None] = mapped_column(
        String(COMPANY_NAME_MAX_LENGTH),
        default = None,
    )
    bio: Mapped[str | None] = mapped_column(
        Text,
        default = None,
    )
    website: Mapped[str | None] = mapped_column(
        String(WEBSITE_MAX_LENGTH),
        default = None,
    )

    refresh_tokens: Mapped[list[RefreshToken]] = relationship(
        back_populates = "user",
        cascade = "all, delete-orphan",
        passive_deletes = True,
        lazy = "raise",
    )

    programs: Mapped[list[Program]] = relationship(
        back_populates = "company",
        cascade = "all, delete-orphan",
        passive_deletes = True,
        lazy = "raise",
    )

    reports: Mapped[list[Report]] = relationship(
        back_populates = "researcher",
        cascade = "all, delete-orphan",
        passive_deletes = True,
        lazy = "raise",
    )
