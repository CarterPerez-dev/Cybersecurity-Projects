"""
ⒸAngelaMos | 2025
base_repository.py

Queries that are the same for every model

A subclass names its model and inherits the methods that load, lock,
count, create, update and delete its records. They keep no state and
take the session from the caller. Changes are flushed here, and the
session manager commits them when the request is done.

Key exports:
  BaseRepository - generic class, typed by the model of the subclass

Connects to:
  Base.py - every model inherits Base
  repository.py of user, auth, program and report - inherit from it
"""

from collections.abc import Sequence
from typing import (
    Any,
    Generic,
    TypeVar,
)
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .Base import Base


ModelT = TypeVar("ModelT", bound = Base)


class BaseRepository(Generic[ModelT]):
    """
    Generic repository with common CRUD operations
    """
    model: type[ModelT]

    @classmethod
    async def get_by_id(
        cls,
        session: AsyncSession,
        id: UUID,
    ) -> ModelT | None:
        """
        Get a single record by ID
        """
        return await session.get(cls.model, id)

    @classmethod
    async def lock(
        cls,
        session: AsyncSession,
        id: UUID,
    ) -> ModelT | None:
        """
        Reload a record by ID and lock it until the transaction ends

        Other transactions can still insert rows that refer to it
        """
        return await session.get(
            cls.model,
            id,
            populate_existing = True,
            with_for_update = {"key_share": True},
        )

    @classmethod
    async def get_multi(
        cls,
        session: AsyncSession,
        skip: int = 0,
        limit: int = 100,
    ) -> Sequence[ModelT]:
        """
        Get multiple records with pagination
        """
        result = await session.execute(select(cls.model).offset(skip).limit(limit))
        return result.scalars().all()

    @classmethod
    async def count(cls, session: AsyncSession) -> int:
        """
        Count total records
        """
        result = await session.execute(select(func.count()).select_from(cls.model))
        return result.scalar_one()

    @classmethod
    async def create(
        cls,
        session: AsyncSession,
        **kwargs: Any,
    ) -> ModelT:
        """
        Create a new record
        """
        instance = cls.model(**kwargs)
        session.add(instance)
        await session.flush()
        await session.refresh(instance)
        return instance

    @classmethod
    async def update(
        cls,
        session: AsyncSession,
        instance: ModelT,
        **kwargs: Any,
    ) -> ModelT:
        """
        Update an existing record

        Without a change there is nothing to store and nothing to read back, which would
        fail if another request has just deleted the record
        """
        for key, value in kwargs.items():
            setattr(instance, key, value)
        if session.is_modified(instance):
            await session.flush()
            await session.refresh(instance)
        return instance

    @classmethod
    async def delete(
        cls,
        session: AsyncSession,
        instance: ModelT,
    ) -> None:
        """
        Delete a record
        """
        await session.delete(instance)
        await session.flush()
