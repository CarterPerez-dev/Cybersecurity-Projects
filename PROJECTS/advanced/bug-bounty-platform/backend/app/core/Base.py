"""
ⒸAngelaMos | 2025
Base.py

Base class and mixins of the database models

Every model inherits Base, UUIDMixin and TimestampMixin. Constraints and
indexes get fixed names from NAMING_CONVENTION, so that a migration can
name what it drops. No model uses SoftDeleteMixin, deleting a record
deletes its row.

Key exports:
  Base - declarative base with the metadata of all tables
  UUIDMixin, TimestampMixin - id as a UUID v7, created_at and updated_at
  SoftDeleteMixin - deleted_at and is_deleted, for rows that should stay

Connects to:
  base_repository.py - queries for any model that inherits Base
  env.py - Alembic compares Base.metadata with the database
"""

from uuid import UUID
from datetime import UTC, datetime

import uuid6
from sqlalchemy.orm import (
    Mapped,
    mapped_column,
    DeclarativeBase,
)
from sqlalchemy import (
    DateTime,
    MetaData,
    func,
)
from sqlalchemy.ext.asyncio import AsyncAttrs


NAMING_CONVENTION = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(AsyncAttrs, DeclarativeBase):
    """
    Base class for all SQLAlchemy models
    """
    metadata = MetaData(naming_convention = NAMING_CONVENTION)


class UUIDMixin:
    """
    Mixin for UUID v7 primary key

    UUID v7 is time sortable and distributed safe, optimal for B tree indexes
    """
    id: Mapped[UUID] = mapped_column(
        primary_key = True,
        default = uuid6.uuid7,
    )


class TimestampMixin:
    """
    Mixin for created_at and updated_at timestamps
    """
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone = True),
        default = lambda: datetime.now(UTC),
        server_default = func.now(),
    )
    updated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone = True),
        default = None,
        onupdate = lambda: datetime.now(UTC),
        server_onupdate = func.now(),
    )


class SoftDeleteMixin:
    """
    Mixin for soft delete functionality
    """
    deleted_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone = True),
        default = None,
    )
    is_deleted: Mapped[bool] = mapped_column(default = False)

    def soft_delete(self) -> None:
        """
        Mark the row as deleted now
        """
        self.is_deleted = True
        self.deleted_at = datetime.now(UTC)

    def restore(self) -> None:
        """
        Remove the mark and the time of the deletion
        """
        self.is_deleted = False
        self.deleted_at = None
