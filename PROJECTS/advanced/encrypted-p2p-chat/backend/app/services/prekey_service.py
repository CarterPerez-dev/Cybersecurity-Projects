"""
©AngelaMos | 2026
prekey_service.py

Stores the public keys of users and hands out prekey bundles

A user has one identity, one signed prekey in use and a supply of one-time
prekeys. An upload is refused if the Ed25519 key in it did not sign the prekey in
it, since no contact would accept a bundle made of them. A one-time prekey goes to
a single sender, also when several ask at the same moment, because its row is
locked while it is taken. When none is left, the bundle comes without one. A new
X25519 identity key retires the supply that belonged to the old one.

Key exports:
  prekey_service - The instance that the app shares
  PreKeyBundle - What a sender needs to start a chat
  PublishedKeys - What the server holds for a user

Connects to:
  encryption.py - routes for uploads and bundles
  websocket_service.py - compares messages with the published X25519 identity keys
  User.py, IdentityKey.py, SignedPrekey.py, OneTimePrekey.py - its tables
"""

import logging
from datetime import (
    UTC,
    datetime,
)
from dataclasses import dataclass
from uuid import UUID

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_der_public_key
from sqlalchemy import func, update
from sqlmodel import col, select
from sqlalchemy.exc import IntegrityError
from sqlmodel.ext.asyncio.session import AsyncSession
from webauthn.helpers import base64url_to_bytes

from app.core.exceptions import (
    DatabaseError,
    InvalidDataError,
    UserNotFoundError,
)
from app.models.User import User
from app.models.IdentityKey import IdentityKey
from app.models.SignedPrekey import SignedPrekey
from app.models.OneTimePrekey import OneTimePrekey


logger = logging.getLogger(__name__)


@dataclass
class PreKeyBundle:
    """
    Recipient prekey bundle for X3DH protocol

    issued_at comes from the clock that dates messages, so a client can
    tell which messages were sent before the identity in the bundle
    """
    identity_key: str
    identity_key_ed25519: str
    signed_prekey: str
    signed_prekey_signature: str
    one_time_prekey: str | None
    issued_at: datetime


@dataclass
class PublishedKeys:
    """
    Which of a user's own keys the server is handing out
    """
    identity_key: str | None
    identity_key_ed25519: str | None
    signed_prekey: str | None
    signed_prekey_signature: str | None
    one_time_prekeys_left: int


def _is_signed(signing_key: str, prekey: str, signature: str) -> bool:
    """
    Whether an Ed25519 key made a signature over the bytes of a prekey
    """
    try:
        signer = load_der_public_key(base64url_to_bytes(signing_key))
        if not isinstance(signer, Ed25519PublicKey):
            return False
        signer.verify(base64url_to_bytes(signature), base64url_to_bytes(prekey))
    except (ValueError, UnsupportedAlgorithm, InvalidSignature):
        return False
    return True


class PrekeyService:
    """
    Manages publication and retrieval of client-generated public prekey bundles
    """
    async def store_client_keys(
        self,
        session: AsyncSession,
        user_id: UUID,
        identity_key: str,
        identity_key_ed25519: str,
        signed_prekey: str,
        signed_prekey_signature: str,
        one_time_prekeys: list[str]
    ) -> PublishedKeys:
        """
        Stores client generated public keys for E2E encryption

        Uploading the same keys twice changes nothing, so a client that
        lost the response can safely send them again
        """
        if not _is_signed(
                identity_key_ed25519,
                signed_prekey,
                signed_prekey_signature,
        ):
            raise InvalidDataError("The signature does not fit the signed prekey")

        await self._lock_user(session, user_id)

        identity = await self._identity(session, user_id)
        if identity is None:
            identity = IdentityKey(
                user_id = user_id,
                public_key = identity_key,
                public_key_ed25519 = identity_key_ed25519,
            )
            session.add(identity)
        elif identity.public_key != identity_key:
            await self._retire_one_time_prekeys(session, user_id)
        identity.public_key = identity_key
        identity.public_key_ed25519 = identity_key_ed25519

        await self._publish_signed_prekey(
            session,
            user_id,
            signed_prekey,
            signed_prekey_signature,
        )
        await self._add_one_time_prekeys(session, user_id, one_time_prekeys)

        try:
            await session.commit()
        except IntegrityError as e:
            await session.rollback()
            logger.error("Database error storing client keys: %s", e)
            raise DatabaseError("Failed to store client keys") from e

        logger.info("Stored client keys for user %s", user_id)
        return await self.get_published_keys(session, user_id)

    async def get_published_keys(
        self,
        session: AsyncSession,
        user_id: UUID,
    ) -> PublishedKeys:
        """
        What the server currently hands out for a user
        """
        identity = await self._identity(session, user_id)
        signed = await self._active_signed_prekey(session, user_id)
        unused = await session.exec(
            select(func.count()).select_from(OneTimePrekey).where(
                col(OneTimePrekey.user_id) == user_id,
                col(OneTimePrekey.is_used).is_(False),
            )
        )
        return PublishedKeys(
            identity_key = identity.public_key if identity else None,
            identity_key_ed25519 = identity.public_key_ed25519 if identity else None,
            signed_prekey = signed.public_key if signed else None,
            signed_prekey_signature = signed.signature if signed else None,
            one_time_prekeys_left = unused.one(),
        )

    async def get_identity_keys(
        self,
        session: AsyncSession,
        *user_ids: UUID,
    ) -> dict[UUID,
              str]:
        """
        The identity key the server hands out for each of these users
        """
        result = await session.exec(
            select(IdentityKey.user_id,
                   IdentityKey.public_key).where(
                       col(IdentityKey.user_id).in_(user_ids)
                   )
        )
        return dict(result.all())

    async def get_prekey_bundle(
        self,
        session: AsyncSession,
        user_id: UUID
    ) -> PreKeyBundle:
        """
        Retrieves prekey bundle for initiating X3DH key exchange
        """
        identity = await self._identity(session, user_id)
        if identity is None:
            raise InvalidDataError("User has not uploaded keys yet")

        signed = await self._active_signed_prekey(session, user_id)
        if signed is None:
            raise InvalidDataError("User has no active signed prekey")

        one_time = await self._spend_one_time_prekey(session, user_id)
        logger.info(
            "Retrieved prekey bundle for user %s (OPK: %s)",
            user_id,
            'yes' if one_time else 'no'
        )
        return PreKeyBundle(
            identity_key = identity.public_key,
            identity_key_ed25519 = identity.public_key_ed25519,
            signed_prekey = signed.public_key,
            signed_prekey_signature = signed.signature,
            one_time_prekey = one_time,
            issued_at = datetime.now(UTC),
        )

    @staticmethod
    async def _lock_user(session: AsyncSession, user_id: UUID) -> None:
        """
        Make concurrent uploads for one user wait for each other
        """
        result = await session.exec(
            select(User.id).where(col(User.id) == user_id).with_for_update()
        )
        if result.one_or_none() is None:
            raise UserNotFoundError("User not found")

    @staticmethod
    async def _identity(session: AsyncSession, user_id: UUID) -> IdentityKey | None:
        """
        The identity that a user has published, if there is one
        """
        result = await session.exec(
            select(IdentityKey).where(col(IdentityKey.user_id) == user_id)
        )
        return result.one_or_none()

    @staticmethod
    async def _active_signed_prekey(
        session: AsyncSession,
        user_id: UUID,
    ) -> SignedPrekey | None:
        """
        The signed prekey that goes into a user's bundles, if there is one
        """
        result = await session.exec(
            select(SignedPrekey).where(
                col(SignedPrekey.user_id) == user_id,
                col(SignedPrekey.is_active).is_(True),
            ).order_by(col(SignedPrekey.key_id).desc()).limit(1)
        )
        return result.one_or_none()

    @staticmethod
    async def _retire_one_time_prekeys(session: AsyncSession, user_id: UUID) -> None:
        """
        Stop handing out prekeys whose private halves belonged to an
        identity the user no longer has
        """
        await session.exec(
            update(OneTimePrekey).where(col(OneTimePrekey.user_id) == user_id
                                        ).values(is_used = True)
        )

    async def _publish_signed_prekey(
        self,
        session: AsyncSession,
        user_id: UUID,
        public_key: str,
        signature: str,
    ) -> None:
        """
        Put a signed prekey in place of the current one, or renew its signature
        """
        current = await self._active_signed_prekey(session, user_id)
        if current is not None and current.public_key == public_key:
            current.signature = signature
            return

        await session.exec(
            update(SignedPrekey).where(col(SignedPrekey.user_id) == user_id
                                       ).values(is_active = False)
        )
        session.add(
            SignedPrekey(
                user_id = user_id,
                key_id = await self._next_key_id(session,
                                                 SignedPrekey,
                                                 user_id),
                public_key = public_key,
                signature = signature,
                is_active = True,
            )
        )

    async def _add_one_time_prekeys(
        self,
        session: AsyncSession,
        user_id: UUID,
        public_keys: list[str],
    ) -> None:
        """
        Add prekeys the server has never seen

        One that was already handed out must not become available again,
        because two senders would then share it
        """
        result = await session.exec(
            select(OneTimePrekey.public_key
                   ).where(col(OneTimePrekey.user_id) == user_id)
        )
        known = set(result.all())
        fresh = [key for key in dict.fromkeys(public_keys) if key not in known]

        next_id = await self._next_key_id(session, OneTimePrekey, user_id)
        session.add_all(
            OneTimePrekey(user_id = user_id,
                          key_id = key_id,
                          public_key = key)
            for key_id, key in enumerate(fresh, start = next_id)
        )

    @staticmethod
    async def _next_key_id(
        session: AsyncSession,
        model: type[SignedPrekey] | type[OneTimePrekey],
        user_id: UUID,
    ) -> int:
        """
        The number after the highest key id that a user has in a table
        """
        result = await session.exec(
            select(func.max(model.key_id)).where(col(model.user_id) == user_id)
        )
        return (result.one() or 0) + 1

    @staticmethod
    async def _spend_one_time_prekey(
        session: AsyncSession,
        user_id: UUID,
    ) -> str | None:
        """
        Take one unused prekey, skipping any that another request is
        taking at the same moment
        """
        result = await session.exec(
            select(OneTimePrekey).where(
                col(OneTimePrekey.user_id) == user_id,
                col(OneTimePrekey.is_used).is_(False),
            ).order_by(col(OneTimePrekey.key_id)
                       ).limit(1).with_for_update(skip_locked = True)
        )
        prekey = result.one_or_none()
        if prekey is None:
            return None

        prekey.is_used = True
        await session.commit()
        return prekey.public_key


prekey_service = PrekeyService()
