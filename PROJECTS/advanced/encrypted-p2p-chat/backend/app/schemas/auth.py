"""
©AngelaMos | 2026
auth.py

Models for accounts and passkeys, and the rules for names

A username is trimmed and converted to lower case, so no two of them differ in
case only. A display name may have letters from any language but no brackets and
no @, so nobody can be called "Bob (@bob)". The options and Verified models
carry results from the passkey manager to the auth service.

Key exports:
  Username, DisplayName - Text types with the rules for names
  UserResponse - An account, as its owner and everybody who searches sees it

Connects to:
  auth.py (api) - uses the request and response models
  auth_service.py - takes the requests
  passkey_manager.py - returns the options and the verified data
"""

from datetime import datetime
from typing import Annotated, Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints
from webauthn.helpers.structs import AuthenticatorTransport

from app.config import (
    DEVICE_NAME_MAX_LENGTH,
    DISPLAY_NAME_MAX_LENGTH,
    DISPLAY_NAME_MIN_LENGTH,
    DISPLAY_NAME_PATTERN,
    USERNAME_MAX_LENGTH,
    USERNAME_MIN_LENGTH,
    USERNAME_PATTERN,
    USER_SEARCH_DEFAULT_LIMIT,
    USER_SEARCH_MAX_LIMIT,
    USER_SEARCH_MIN_LENGTH,
)


Username = Annotated[
    str,
    StringConstraints(
        strip_whitespace = True,
        to_lower = True,
        min_length = USERNAME_MIN_LENGTH,
        max_length = USERNAME_MAX_LENGTH,
        pattern = USERNAME_PATTERN,
    ),
]

DisplayName = Annotated[
    str,
    StringConstraints(
        strip_whitespace = True,
        min_length = DISPLAY_NAME_MIN_LENGTH,
        max_length = DISPLAY_NAME_MAX_LENGTH,
        pattern = DISPLAY_NAME_PATTERN,
    ),
]


class RegistrationOptionsResponse(BaseModel):
    """
    WebAuthn registration options returned to client
    """
    options: dict[str, Any]
    challenge: bytes


class VerifiedRegistration(BaseModel):
    """
    Verified WebAuthn registration data
    """
    credential_id: bytes
    credential_public_key: bytes
    sign_count: int
    aaguid: str
    attestation_format: str
    backup_eligible: bool
    backup_state: bool
    transports: set[AuthenticatorTransport]


class AuthenticationOptionsResponse(BaseModel):
    """
    WebAuthn authentication options returned to client
    """
    options: dict[str, Any]
    challenge: bytes


class VerifiedAuthentication(BaseModel):
    """
    Verified WebAuthn authentication data
    """
    new_sign_count: int
    backup_state: bool
    backup_eligible: bool


class RegistrationBeginRequest(BaseModel):
    """
    Request to begin passkey registration
    """
    username: Username
    display_name: DisplayName


class RegistrationCompleteRequest(BaseModel):
    """
    Request to complete passkey registration
    """
    username: Username
    credential: dict[str, Any]
    device_name: str | None = Field(
        default = None,
        max_length = DEVICE_NAME_MAX_LENGTH,
    )


class AuthenticationBeginRequest(BaseModel):
    """
    Request to begin passkey authentication
    """
    username: Username | None = None


class AuthenticationCompleteRequest(BaseModel):
    """
    Request to complete passkey authentication
    """
    credential: dict[str, Any]


class UserResponse(BaseModel):
    """
    User data response
    """
    model_config = ConfigDict(from_attributes = True)

    id: UUID
    username: str
    display_name: str
    is_active: bool
    is_verified: bool
    created_at: datetime


class UserSearchRequest(BaseModel):
    """
    Request to search for users
    """
    query: str = Field(
        min_length = USER_SEARCH_MIN_LENGTH,
        max_length = USERNAME_MAX_LENGTH,
    )
    limit: int = Field(
        default = USER_SEARCH_DEFAULT_LIMIT,
        ge = 1,
        le = USER_SEARCH_MAX_LIMIT,
    )


class UserSearchResponse(BaseModel):
    """
    Response containing search results
    """
    users: list[UserResponse]
