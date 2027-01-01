"""
ⒸAngelaMos | 2025
repository.py

Queries for accounts

update_password stores a new hash and ends no session. A caller that
wants to end the sessions of a user calls end_all_sessions in
auth/repository.py.

Key exports:
  UserRepository - accounts by address, ID and role

Connects to:
  User.py - the model
  base_repository.py - inherits the common queries
  service.py, auth/service.py - sign-up, login and changes to an account
  core/dependencies.py - loads the user of a request
  auth/repository.py - locks the owner of a refresh token
"""

from collections.abc import Sequence
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from config import UserRole
from .User import User
from core.base_repository import BaseRepository


class UserRepository(BaseRepository[User]):
    """
    Repository for User model database operations
    """
    model = User

    @classmethod
    async def get_by_email(
        cls,
        session: AsyncSession,
        email: str,
    ) -> User | None:
        """
        Get user by email address
        """
        result = await session.execute(select(User).where(User.email == email))
        return result.scalars().first()

    @classmethod
    async def get_by_id(
        cls,
        session: AsyncSession,
        id: UUID,
    ) -> User | None:
        """
        Get user by ID
        """
        return await session.get(User, id)

    @classmethod
    async def lock_active_admins(cls, session: AsyncSession) -> Sequence[UUID]:
        """
        Get the IDs of all admins who can sign in, locked until the transaction ends

        Without the lock two admins could remove each other at the same moment, because
        each request would still find the admin the other one is about to remove
        """
        result = await session.execute(
            select(User.id).where(User.role == UserRole.ADMIN,
                                  User.is_active).order_by(User.id).with_for_update(
                                      key_share = True
                                  )
        )
        return result.scalars().all()

    @classmethod
    async def email_exists(
        cls,
        session: AsyncSession,
        email: str,
    ) -> bool:
        """
        Check if email is already registered
        """
        result = await session.execute(select(User.id).where(User.email == email))
        return result.scalars().first() is not None

    @classmethod
    async def admin_exists(cls, session: AsyncSession) -> bool:
        """
        Check if any user has the admin role
        """
        result = await session.execute(
            select(User.id).where(User.role == UserRole.ADMIN).limit(1)
        )
        return result.scalars().first() is not None

    @classmethod
    async def create_user(
        cls,
        session: AsyncSession,
        email: str,
        hashed_password: str,
        full_name: str | None = None,
        role: UserRole = UserRole.USER,
    ) -> User:
        """
        Create a new user
        """
        user = User(
            email = email,
            hashed_password = hashed_password,
            full_name = full_name,
            role = role,
        )
        session.add(user)
        await session.flush()
        await session.refresh(user)
        return user

    @classmethod
    async def update_password(
        cls,
        session: AsyncSession,
        user: User,
        hashed_password: str,
    ) -> User:
        """
        Store a new password hash, which ends no session of the user
        """
        user.hashed_password = hashed_password
        await session.flush()
        await session.refresh(user)
        return user
