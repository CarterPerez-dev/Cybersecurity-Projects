"""
ⒸAngelaMos | 2025
User.py

User model for authentication and user management

An account is an email address, the bcrypt hash of a password, and is_active.
Only the unique index keeps it to one account for each address, since
register_user() does not look first. While is_active is off, the user can
neither log in nor go on with an old token.

Connects to:
  Base.py - BaseModel
  user_repository.py - all queries for accounts
  auth_service.py - checks password and is_active at login
  dependencies.py - checks is_active at every later request
  Scan.py - adds scans, the list of what the user scanned
"""

from sqlalchemy import (
    Boolean,
    Column,
    String,
)

from config import settings
from .Base import BaseModel


class User(BaseModel):
    """
    Stores authentication credentials and user information
    """

    __tablename__ = "users"

    email = Column(
        String(settings.EMAIL_MAX_LENGTH),
        unique = True,
        nullable = False,
        index = True,
    )
    hashed_password = Column(String, nullable = False)
    is_active = Column(Boolean, default = True, nullable = False)

    def __repr__(self) -> str:
        """
        String representation of User
        """
        return f"<User(id={self.id}, email={self.email})>"

    @property
    def is_authenticated(self) -> bool:
        """
        Check if user is active

        Returns:
            bool: True if user is active
        """
        return self.is_active
