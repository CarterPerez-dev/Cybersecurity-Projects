"""
©AngelaMos | 2026
SignedPrekey.py

The signed prekeys that a user has published

Only the newest one is active and goes into bundles, however old it is. The
browser decides when to publish a new key, and until then the old one is still
handed out.

Connects to:
  prekey_service.py - adds a new key and deactivates the ones before it
  Base.py - timestamps
"""

from uuid import UUID

from sqlmodel import Field

from app.config import SIGNATURE_LENGTH, SIGNED_PREKEY_LENGTH
from app.models.Base import BaseDBModel


class SignedPrekey(BaseDBModel, table = True):
    """
    X25519 signed prekey public half rotated periodically by the client
    """
    __tablename__ = "signed_prekeys"

    id: int = Field(default = None, primary_key = True)
    user_id: UUID = Field(foreign_key = "users.id", nullable = False, index = True)

    key_id: int = Field(nullable = False, index = True)

    public_key: str = Field(nullable = False, max_length = SIGNED_PREKEY_LENGTH)
    signature: str = Field(nullable = False, max_length = SIGNATURE_LENGTH)

    is_active: bool = Field(default = True, nullable = False)

    def __repr__(self) -> str:
        """
        String representation of SignedPrekey
        """
        return f"<SignedPrekey user_id={self.user_id} key_id={self.key_id}>"
