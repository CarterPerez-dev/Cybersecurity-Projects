"""
ⒸAngelaMos | 2025
User.py

Database model of an account

Researchers, companies and admins share one table. Every access token
carries the token_version of its user, so raising it ends all of them at
once. Refresh tokens carry none and have to be revoked separately. The
properties can_submit_reports, can_create_program and
is_verified_company are not used by any route or service.

Connects to:
  RefreshToken.py, Program.py, Report.py - deleted together with the account
  repository.py - queries for accounts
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

    def increment_token_version(self) -> None:
        """
        Invalidate all access tokens of this user, but no refresh token
        """
        self.token_version += 1

    @property
    def is_verified_company(self) -> bool:
        """
        Check if user has the company role, whatever is_verified says
        """
        return self.role == UserRole.COMPANY

    @property
    def can_submit_reports(self) -> bool:
        """
        Check if user has a role that this version of the app knows
        """
        return self.role != UserRole.UNKNOWN

    @property
    def can_create_program(self) -> bool:
        """
        Check if user has a role that this version of the app knows
        """
        return self.role != UserRole.UNKNOWN
