"""
©AngelaMos | 2026
User.py

User accounts, which have passkeys instead of passwords

A passkey knows its account by webauthn_user_handle, a random value that says
nothing about the person. Usernames are unique, and always in lower case because
the models for the requests convert them.

Connects to:
  Credential.py - the passkeys of a user
  auth_service.py - creates and finds the accounts
  prekey_service.py - locks the row while keys are uploaded
  dependencies.py - current_user() returns one
"""

from typing import TYPE_CHECKING
from uuid import UUID, uuid4

from sqlmodel import (
    Field,
    Relationship,
)
from app.config import (
    DISPLAY_NAME_MAX_LENGTH,
    USERNAME_MAX_LENGTH,
)
from app.models.Base import BaseDBModel

if TYPE_CHECKING:
    from app.models.Credential import Credential


class User(BaseDBModel, table = True):
    """
    User account with WebAuthn passkey authentication
    """
    __tablename__ = "users"

    id: UUID = Field(default_factory = uuid4, primary_key = True, nullable = False)
    username: str = Field(
        unique = True,
        index = True,
        nullable = False,
        max_length = USERNAME_MAX_LENGTH
    )
    display_name: str = Field(nullable = False, max_length = DISPLAY_NAME_MAX_LENGTH)
    is_active: bool = Field(default = True, nullable = False)
    is_verified: bool = Field(default = False, nullable = False)

    webauthn_user_handle: bytes = Field(
        nullable = False,
        max_length = 64,
    )

    credentials: list["Credential"] = Relationship(back_populates = "user")

    def __repr__(self) -> str:
        """
        String representation of User
        """
        return f"<User {self.username}>"
