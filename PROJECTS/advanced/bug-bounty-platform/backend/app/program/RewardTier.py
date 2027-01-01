"""
ⒸAngelaMos | 2025
RewardTier.py

Database model of the bounty range for one severity

min_bounty and max_bounty are in cents, and USD is the only currency. The
constraints allow one range for each severity of a program, and none that
ends below its start.

Connects to:
  Program.py - the program it belongs to and is deleted with
  repository.py - RewardTierRepository loads, creates and deletes tiers
"""

from __future__ import annotations

from typing import TYPE_CHECKING
from uuid import UUID

from sqlalchemy import CheckConstraint, ForeignKey, String, UniqueConstraint
from sqlalchemy.orm import (
    Mapped,
    mapped_column,
    relationship,
)

from config import (
    CURRENCY_MAX_LENGTH,
    Currency,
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


class RewardTier(Base, UUIDMixin, TimestampMixin):
    """
    Bounty reward tier by severity for a program
    """
    __tablename__ = "reward_tiers"
    __table_args__ = (
        UniqueConstraint("program_id",
                         "severity"),
        CheckConstraint("max_bounty >= min_bounty",
                        name = "bounty_range"),
    )

    program_id: Mapped[UUID] = mapped_column(
        ForeignKey("programs.id",
                   ondelete = "CASCADE"),
        index = True,
    )

    severity: Mapped[Severity] = mapped_column(
        SafeEnum(Severity),
    )

    min_bounty: Mapped[int] = mapped_column(default = 0)
    max_bounty: Mapped[int] = mapped_column(default = 0)

    currency: Mapped[str] = mapped_column(
        String(CURRENCY_MAX_LENGTH),
        default = Currency.USD,
    )

    program: Mapped[Program] = relationship(
        back_populates = "reward_tiers",
        lazy = "raise",
    )
