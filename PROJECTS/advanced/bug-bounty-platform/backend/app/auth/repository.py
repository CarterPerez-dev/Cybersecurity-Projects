"""
ⒸAngelaMos | 2025
repository.py

Queries for refresh tokens

The queries take hashes and never see a token itself. Storing a new
token deletes the expired ones of the same user, which stands in for a
cleanup job.

Key exports:
  RefreshTokenRepository - finds, creates and revokes tokens, locks their owner

Connects to:
  RefreshToken.py - the model
  base_repository.py - inherits the common queries
  user/repository.py - locks the owner of a token
  service.py, user/service.py - login, refresh, logout and password changes
"""

from uuid import UUID
from datetime import UTC, datetime

from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from .RefreshToken import RefreshToken
from core.base_repository import BaseRepository
from user.User import User
from user.repository import UserRepository


class RefreshTokenRepository(BaseRepository[RefreshToken]):
    """
    Repository for RefreshToken model database operations

    Lock the user before issuing or revoking tokens. Updating the user takes the same
    lock, so no token can appear while others are being revoked
    """
    model = RefreshToken

    @classmethod
    async def lock_owner(
        cls,
        session: AsyncSession,
        token_hash: str,
    ) -> User | None:
        """
        Get the user a refresh token belongs to, locked

        Read the token itself afterwards, because another request may have spent it
        while this one was waiting for the lock
        """
        result = await session.execute(
            select(RefreshToken.user_id).where(RefreshToken.token_hash == token_hash)
        )
        user_id = result.scalars().first()
        return await UserRepository.lock(session, user_id) if user_id else None

    @classmethod
    async def get_by_hash(
        cls,
        session: AsyncSession,
        token_hash: str,
    ) -> RefreshToken | None:
        """
        Get refresh token by its hash
        """
        result = await session.execute(
            select(RefreshToken).where(RefreshToken.token_hash == token_hash)
        )
        return result.scalars().first()

    @classmethod
    async def get_valid_by_hash(
        cls,
        session: AsyncSession,
        token_hash: str,
    ) -> RefreshToken | None:
        """
        Get valid (not revoked, not expired) refresh token by hash
        """
        result = await session.execute(
            select(RefreshToken).where(
                RefreshToken.token_hash == token_hash,
                RefreshToken.is_revoked == False,
                RefreshToken.expires_at > datetime.now(UTC),
            )
        )
        return result.scalars().first()

    @classmethod
    async def create_token(
        cls,
        session: AsyncSession,
        user_id: UUID,
        token_hash: str,
        family_id: UUID,
        expires_at: datetime,
        device_id: str | None = None,
        device_name: str | None = None,
        ip_address: str | None = None,
    ) -> RefreshToken:
        """
        Create a new refresh token and delete the expired ones of the user

        Revoked tokens stay until they expire, because their reuse has to be noticed
        """
        await session.execute(
            delete(RefreshToken).where(
                RefreshToken.user_id == user_id,
                RefreshToken.expires_at < datetime.now(UTC),
            ).execution_options(synchronize_session = False)
        )

        token = RefreshToken(
            user_id = user_id,
            token_hash = token_hash,
            family_id = family_id,
            expires_at = expires_at,
            device_id = device_id,
            device_name = device_name,
            ip_address = ip_address,
        )
        session.add(token)
        await session.flush()
        await session.refresh(token)
        return token

    @classmethod
    async def revoke_token(
        cls,
        session: AsyncSession,
        token: RefreshToken,
    ) -> RefreshToken:
        """
        Revoke a single token
        """
        token.revoke()
        await session.flush()
        await session.refresh(token)
        return token

    @classmethod
    async def revoke_family(
        cls,
        session: AsyncSession,
        family_id: UUID,
    ) -> int:
        """
        Revoke all tokens in a family (for replay attack response)

        Returns count of revoked tokens
        """
        result = await session.execute(
            update(RefreshToken).where(
                RefreshToken.family_id == family_id,
                RefreshToken.is_revoked == False,
            ).values(is_revoked = True,
                     revoked_at = datetime.now(UTC))
        )
        await session.flush()
        return result.rowcount or 0

    @classmethod
    async def revoke_all_user_tokens(
        cls,
        session: AsyncSession,
        user_id: UUID,
    ) -> int:
        """
        Revoke all tokens for a user (logout all devices)

        Returns count of revoked tokens
        """
        result = await session.execute(
            update(RefreshToken).where(
                RefreshToken.user_id == user_id,
                RefreshToken.is_revoked == False,
            ).values(is_revoked = True,
                     revoked_at = datetime.now(UTC))
        )
        await session.flush()
        return result.rowcount or 0

    @classmethod
    async def get_user_active_sessions(
        cls,
        session: AsyncSession,
        user_id: UUID,
    ) -> list[RefreshToken]:
        """
        Get all active sessions for a user
        """
        result = await session.execute(
            select(RefreshToken).where(
                RefreshToken.user_id == user_id,
                RefreshToken.is_revoked == False,
                RefreshToken.expires_at > datetime.now(UTC),
            )
        )
        return list(result.scalars().all())
