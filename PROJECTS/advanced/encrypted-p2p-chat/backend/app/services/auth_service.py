"""
©AngelaMos | 2026
auth_service.py

Registration, sign-in and the search for users

Each flow has a begin and a complete half. The first creates a WebAuthn
challenge and remembers it in Redis. The second takes it out again, has the
answer checked and saves the result. A new user and the passkey are saved in one
transaction, because nobody could sign in to an account without one. Starting a
session is left to the routes.

Connects to:
  passkey_manager.py - creates the options and checks the answers
  redis_manager.py - keeps a challenge between the two halves
  User.py, Credential.py - the tables it works on
  auth.py (api) - calls it and starts the session
  dependencies.py - loads the user of a session with it
"""

import json
import logging
import secrets
from typing import Any
from uuid import UUID
from datetime import UTC, datetime

from sqlmodel import col, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import selectinload
from sqlmodel.ext.asyncio.session import AsyncSession
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.exceptions import WebAuthnException

from app.config import USER_SEARCH_DEFAULT_LIMIT, WEBAUTHN_USER_HANDLE_BYTES
from app.core.exceptions import (
    ChallengeExpiredError,
    CredentialNotFoundError,
    CredentialVerificationError,
    DatabaseError,
    InvalidDataError,
    UserExistsError,
    UserInactiveError,
    UserNotFoundError,
)
from app.core.passkey.passkey_manager import passkey_manager
from app.core.redis_manager import RegistrationContext, redis_manager
from app.models.Credential import Credential
from app.models.User import User
from app.schemas.auth import (
    AuthenticationBeginRequest,
    AuthenticationCompleteRequest,
    RegistrationBeginRequest,
    RegistrationCompleteRequest,
    VerifiedAuthentication,
    VerifiedRegistration,
)


logger = logging.getLogger(__name__)


class AuthService:
    """
    Service for managing user authentication and credentials
    """
    async def create_user(
        self,
        session: AsyncSession,
        username: str,
        display_name: str,
        webauthn_user_handle: bytes,
    ) -> User:
        """
        Add a new user to the open transaction

        The unique constraint decides who gets a name, because a check
        beforehand lets two simultaneous registrations both pass it
        """
        user = User(
            username = username,
            display_name = display_name,
            webauthn_user_handle = webauthn_user_handle,
        )
        session.add(user)

        try:
            await session.flush()
        except IntegrityError as e:
            await session.rollback()
            logger.warning("Attempted to create duplicate user: %s", username)
            raise UserExistsError(f"Username {username} already exists") from e
        return user

    async def store_credential(
        self,
        session: AsyncSession,
        user_id: UUID,
        verified: VerifiedRegistration,
        device_name: str | None = None,
    ) -> Credential:
        """
        Add a verified WebAuthn credential to the open transaction
        """
        credential = Credential(
            user_id = user_id,
            credential_id = bytes_to_base64url(verified.credential_id),
            public_key = bytes_to_base64url(verified.credential_public_key),
            sign_count = verified.sign_count,
            aaguid = verified.aaguid,
            backup_eligible = verified.backup_eligible,
            backup_state = verified.backup_state,
            attestation_type = verified.attestation_format,
            transports = ",".join(sorted(verified.transports)) or None,
            device_name = device_name,
            last_used_at = datetime.now(UTC),
        )
        session.add(credential)

        try:
            await session.flush()
        except IntegrityError as e:
            await session.rollback()
            logger.error("Database integrity error storing credential: %s", e)
            raise DatabaseError("Failed to store credential") from e
        return credential

    async def record_sign_in(
        self,
        session: AsyncSession,
        credential: Credential,
        verified: VerifiedAuthentication,
    ) -> None:
        """
        Save what the authenticator reported about itself this time

        The counter is what exposes a cloned authenticator later, so it
        is saved before the user is given a session
        """
        if credential.backup_state != verified.backup_state:
            logger.warning(
                "Credential %s... backup state changed: %s -> %s",
                credential.credential_id[: 16],
                credential.backup_state,
                verified.backup_state,
            )

        credential.sign_count = verified.new_sign_count
        credential.backup_state = verified.backup_state
        credential.backup_eligible = verified.backup_eligible
        credential.last_used_at = datetime.now(UTC)
        await session.commit()

    async def get_user_by_username(
        self,
        session: AsyncSession,
        username: str,
    ) -> User | None:
        """
        Retrieve user by username with credentials relationship eager loaded
        """
        result = await session.exec(
            select(User).where(User.username == username).options(
                selectinload(User.credentials)
            )
        )
        return result.one_or_none()

    async def get_user_by_id(
        self,
        session: AsyncSession,
        user_id: UUID,
    ) -> User | None:
        """
        Retrieve user by ID
        """
        return await session.get(User, user_id)

    async def get_credential_by_id(
        self,
        session: AsyncSession,
        credential_id: str,
    ) -> Credential | None:
        """
        Retrieve credential by credential_id
        """
        result = await session.exec(
            select(Credential).where(Credential.credential_id == credential_id)
        )
        return result.one_or_none()

    async def search_users(
        self,
        session: AsyncSession,
        query: str,
        limit: int = USER_SEARCH_DEFAULT_LIMIT,
        exclude_user_id: UUID | None = None,
    ) -> list[User]:
        """
        Search for active users by username or display name
        """
        statement = select(User).where(
            col(User.is_active).is_(True),
            col(User.username).icontains(query,
                                         autoescape = True)
            | col(User.display_name).icontains(query,
                                               autoescape = True),
        ).limit(limit)

        if exclude_user_id is not None:
            statement = statement.where(col(User.id) != exclude_user_id)

        return list((await session.exec(statement)).all())

    async def begin_registration(
        self,
        session: AsyncSession,
        request: RegistrationBeginRequest,
    ) -> dict[str,
              Any]:
        """
        Begin WebAuthn passkey registration flow
        """
        if await self.get_user_by_username(session, request.username):
            logger.warning(
                "Registration attempt for existing user: %s",
                request.username
            )
            raise UserExistsError(f"Username {request.username} already exists")

        user_handle = secrets.token_bytes(WEBAUTHN_USER_HANDLE_BYTES)
        issued = passkey_manager.generate_registration_options(
            user_id = user_handle,
            username = request.username,
            display_name = request.display_name,
        )
        await redis_manager.set_registration_context(
            issued.challenge,
            RegistrationContext(
                username = request.username,
                display_name = request.display_name,
                user_handle = user_handle,
            ),
        )

        logger.info("Started registration for user: %s", request.username)
        return issued.options

    async def complete_registration(
        self,
        session: AsyncSession,
        request: RegistrationCompleteRequest,
    ) -> User:
        """
        Complete WebAuthn passkey registration

        The user and their passkey are saved together or not at all,
        since an account without a passkey can never be signed in to
        """
        challenge = self._challenge_in(request.credential)
        context = await redis_manager.take_registration_context(challenge)

        if context is None or context.username != request.username:
            logger.warning("No pending registration for user: %s", request.username)
            raise ChallengeExpiredError(
                "Challenge expired or not found - please restart registration"
            )

        try:
            verified = passkey_manager.verify_registration(
                credential = request.credential,
                expected_challenge = challenge,
            )
        except WebAuthnException as e:
            logger.warning("Registration verification failed: %s", e)
            raise CredentialVerificationError(
                f"Registration verification failed: {e}"
            ) from e

        user = await self.create_user(
            session = session,
            username = context.username,
            display_name = context.display_name,
            webauthn_user_handle = context.user_handle,
        )
        await self.store_credential(
            session = session,
            user_id = user.id,
            verified = verified,
            device_name = request.device_name,
        )
        await session.commit()

        logger.info("Registration completed for user: %s", user.username)
        return user

    async def begin_authentication(
        self,
        session: AsyncSession,
        request: AuthenticationBeginRequest,
    ) -> dict[str,
              Any]:
        """
        Begin WebAuthn passkey authentication flow
        """
        allow_credentials = None

        if request.username:
            user = await self.get_user_by_username(session, request.username)
            if user is not None and user.is_active:
                allow_credentials = [
                    credential.to_descriptor() for credential in user.credentials
                ]

        issued = passkey_manager.generate_authentication_options(
            allow_credentials = allow_credentials,
        )
        await redis_manager.set_authentication_challenge(issued.challenge)

        logger.info(
            "Started authentication (username hint: %s)",
            request.username or "<discoverable>"
        )
        return issued.options

    async def complete_authentication(
        self,
        session: AsyncSession,
        request: AuthenticationCompleteRequest,
    ) -> User:
        """
        Complete WebAuthn passkey authentication
        """
        credential_id = request.credential.get("id")
        if not isinstance(credential_id, str) or not credential_id:
            raise InvalidDataError("Missing credential ID")

        challenge = self._challenge_in(request.credential)
        if not await redis_manager.take_authentication_challenge(challenge):
            logger.warning("Authentication challenge invalid or expired")
            raise ChallengeExpiredError(
                "Challenge expired or not found - please restart authentication"
            )

        credential = await self.get_credential_by_id(session, credential_id)
        if credential is None:
            logger.warning(
                "Authentication with unknown credential: %s...",
                credential_id[: 16]
            )
            raise CredentialNotFoundError("Credential not found")

        user = await self.get_user_by_id(session, credential.user_id)
        if user is None:
            logger.error("User not found for credential: %s...", credential_id[: 16])
            raise UserNotFoundError("User not found")
        if not user.is_active:
            logger.warning(
                "Authentication attempt for inactive user: %s",
                user.username
            )
            raise UserInactiveError("User account is inactive")

        try:
            verified = passkey_manager.verify_authentication(
                credential = request.credential,
                expected_challenge = challenge,
                credential_public_key = base64url_to_bytes(credential.public_key),
                credential_current_sign_count = credential.sign_count,
            )
        except WebAuthnException as e:
            logger.warning("Authentication verification failed: %s", e)
            raise CredentialVerificationError(
                "Authentication verification failed"
            ) from e

        await self.record_sign_in(session, credential, verified)
        logger.info("Authentication successful for user: %s", user.username)
        return user

    @staticmethod
    def _challenge_in(credential: dict[str, Any]) -> bytes:
        """
        The challenge an authenticator says it signed

        It is only used to look up the matching pending request. Whether
        it was really signed is for the verification step to decide
        """
        try:
            encoded = credential["response"]["clientDataJSON"]
            client_data = json.loads(base64url_to_bytes(encoded))
            return base64url_to_bytes(client_data["challenge"])
        except (KeyError, TypeError, AttributeError, ValueError) as exc:
            raise InvalidDataError("Malformed clientDataJSON") from exc


auth_service = AuthService()
