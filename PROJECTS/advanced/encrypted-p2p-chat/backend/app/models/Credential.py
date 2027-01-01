"""
ⒸAngelaMos | 2025
Credential.py

WebAuthn credential model for passkey storage

A row holds the public key of a passkey, the signature counter from its last use
and whether it can be synced to other devices. For somebody who signs in by
username, to_descriptor() tells the browser which passkey to ask for and how it
can be reached.

Connects to:
  User.py - the account that a passkey belongs to
  auth_service.py - creates, finds and updates the rows
  Base.py - timestamps
"""

from datetime import datetime
from typing import TYPE_CHECKING
from uuid import UUID

from sqlalchemy import DateTime
from sqlmodel import Field, Relationship
from webauthn.helpers import base64url_to_bytes
from webauthn.helpers.structs import (
    AuthenticatorTransport,
    PublicKeyCredentialDescriptor,
)

from app.config import (
    AAGUID_MAX_LENGTH,
    ATTESTATION_TYPE_MAX_LENGTH,
    CREDENTIAL_ID_MAX_LENGTH,
    DISPLAY_NAME_MAX_LENGTH,
    PUBLIC_KEY_MAX_LENGTH,
    TRANSPORT_MAX_LENGTH,
)
from app.models.Base import BaseDBModel

if TYPE_CHECKING:
    from app.models.User import User


class Credential(BaseDBModel, table = True):
    """
    WebAuthn/FIDO2 passkey credential
    """
    __tablename__ = "credentials"

    id: int = Field(default = None, primary_key = True)
    credential_id: str = Field(
        unique = True,
        index = True,
        nullable = False,
        max_length = CREDENTIAL_ID_MAX_LENGTH
    )
    public_key: str = Field(nullable = False, max_length = PUBLIC_KEY_MAX_LENGTH)
    sign_count: int = Field(default = 0, nullable = False)
    aaguid: str | None = Field(default = None, max_length = AAGUID_MAX_LENGTH)

    backup_eligible: bool = Field(default = False, nullable = False)
    backup_state: bool = Field(default = False, nullable = False)
    attestation_type: str | None = Field(
        default = None,
        max_length = ATTESTATION_TYPE_MAX_LENGTH
    )
    transports: str | None = Field(default = None, max_length = TRANSPORT_MAX_LENGTH)

    user_id: UUID = Field(foreign_key = "users.id", nullable = False, index = True)
    user: "User" = Relationship(back_populates = "credentials")

    device_name: str | None = Field(
        default = None,
        max_length = DISPLAY_NAME_MAX_LENGTH
    )
    last_used_at: datetime | None = Field(
        default = None,
        sa_type = DateTime(timezone = True),
    )

    def to_descriptor(self) -> PublicKeyCredentialDescriptor:
        """
        How sign-in options name this passkey

        The transports tell the browser which ways of reaching it are
        worth offering
        """
        return PublicKeyCredentialDescriptor(
            id = base64url_to_bytes(self.credential_id),
            transports = [
                AuthenticatorTransport(name) for name in self.transports.split(",")
            ] if self.transports else None,
        )

    def __repr__(self) -> str:
        """
        String representation of Credential
        """
        return f"<Credential {self.credential_id[:16]}...>"
