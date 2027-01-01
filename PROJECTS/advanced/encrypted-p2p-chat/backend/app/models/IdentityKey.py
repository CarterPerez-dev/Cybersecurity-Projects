"""
©AngelaMos | 2026
IdentityKey.py

The public identity keys of a user, with one row per account

The X25519 key takes part in the key exchange with a new contact. The Ed25519
key verifies the signature on the signed prekey. The private halves stay in the
browser that made them. A second browser that opens the account replaces both.

Connects to:
  prekey_service.py - stores the keys and puts them into bundles
  Base.py - timestamps
"""

from uuid import UUID

from sqlmodel import Field

from app.config import IDENTITY_KEY_LENGTH
from app.models.Base import BaseDBModel


class IdentityKey(BaseDBModel, table = True):
    """
    Long term X25519 identity public key for X3DH protocol
    """
    __tablename__ = "identity_keys"

    id: int = Field(default = None, primary_key = True)
    user_id: UUID = Field(
        foreign_key = "users.id",
        nullable = False,
        unique = True,
        index = True
    )

    public_key: str = Field(nullable = False, max_length = IDENTITY_KEY_LENGTH)
    public_key_ed25519: str = Field(nullable = False, max_length = IDENTITY_KEY_LENGTH)

    def __repr__(self) -> str:
        """
        String representation of IdentityKey
        """
        return f"<IdentityKey user_id={self.user_id}>"
