"""
ⒸAngelaMos | 2025
RefreshToken.py

Database model of a refresh token

A login starts a family, and every token that a refresh creates stays in
it, so a session can be ended as a whole. Only the hash of a token is
stored. device_id and device_name are for clients that identify
themselves, no route fills them yet.

Connects to:
  User.py - the owner, whose tokens are deleted with the account
  repository.py - finds, creates and revokes tokens
  service.py - asks was_just_revoked and is_expired at a refresh
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING
from uuid import UUID

import uuid6
from sqlalchemy import (
    DateTime,
    ForeignKey,
    String,
)
from sqlalchemy.orm import (
    Mapped,
    mapped_column,
    relationship,
)

from config import (
    DEVICE_ID_MAX_LENGTH,
    DEVICE_NAME_MAX_LENGTH,
    IP_ADDRESS_MAX_LENGTH,
    TOKEN_HASH_LENGTH,
    TOKEN_REUSE_GRACE_SECONDS,
)
from core.Base import (
    Base,
    TimestampMixin,
    UUIDMixin,
)

if TYPE_CHECKING:
    from user.User import User


def age_of(moment: datetime) -> timedelta:
    """
    Time since a stored moment, negative if it lies ahead

    Handles both timezone aware and naive datetimes for SQLite compatibility
    """
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo = UTC)
    return datetime.now(UTC) - moment


class RefreshToken(Base, UUIDMixin, TimestampMixin):
    """
    Refresh token for JWT authentication

    Tokens are stored as SHA 256 hashes, never raw
    Family ID enables detection of token reuse attacks
    """
    __tablename__ = "refresh_tokens"

    token_hash: Mapped[str] = mapped_column(
        String(TOKEN_HASH_LENGTH),
        unique = True,
        index = True,
    )

    user_id: Mapped[UUID] = mapped_column(
        ForeignKey("users.id",
                   ondelete = "CASCADE"),
        index = True,
    )

    family_id: Mapped[UUID] = mapped_column(
        default = uuid6.uuid7,
        index = True,
    )

    device_id: Mapped[str | None] = mapped_column(
        String(DEVICE_ID_MAX_LENGTH),
        default = None,
    )
    device_name: Mapped[str | None] = mapped_column(
        String(DEVICE_NAME_MAX_LENGTH),
        default = None,
    )
    ip_address: Mapped[str | None] = mapped_column(
        String(IP_ADDRESS_MAX_LENGTH),
        default = None,
    )

    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone = True),
        index = True,
    )

    is_revoked: Mapped[bool] = mapped_column(default = False)
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone = True),
        default = None,
    )

    user: Mapped[User] = relationship(back_populates = "refresh_tokens")

    def revoke(self) -> None:
        """
        Revoke this token
        """
        self.is_revoked = True
        self.revoked_at = datetime.now(UTC)

    @property
    def was_just_revoked(self) -> bool:
        """
        Check if token was revoked too recently for its reuse to mean theft

        Browser tabs share one cookie, so two of them can send it at the same moment
        """
        if self.revoked_at is None:
            return False
        return age_of(self.revoked_at) < timedelta(seconds = TOKEN_REUSE_GRACE_SECONDS)

    @property
    def is_expired(self) -> bool:
        """
        Check if token has expired
        """
        return age_of(self.expires_at) > timedelta(0)

    @property
    def is_valid(self) -> bool:
        """
        Check if token is usable
        """
        return not self.is_revoked and not self.is_expired
