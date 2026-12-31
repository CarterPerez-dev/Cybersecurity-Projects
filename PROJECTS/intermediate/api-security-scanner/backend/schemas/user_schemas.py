"""
ⒸAngelaMos | 2025
user_schemas.py

User model API validation and serialization

The rules for a password apply at sign-up only, and 72 bytes is the most that
bcrypt can hash. The form of the frontend repeats them in validation.ts. The
docstrings of these classes are shown in the API documentation at /docs.

Key exports:
  UserCreate, UserLogin - bodies of sign-up and login
  UserResponse - an account without the hash of its password
  TokenResponse - the token that a login returns

Connects to:
  auth.py, auth_service.py - use all four
  dependencies.py, scans.py - pass the logged in user on as UserResponse
  config.py - PASSWORD_MIN_LENGTH and BCRYPT_MAX_PASSWORD_BYTES
"""

from __future__ import annotations

import re
from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator
from config import BCRYPT_MAX_PASSWORD_BYTES, settings


class UserCreate(BaseModel):
    """
    Schema for user registration request
    """

    email: EmailStr
    password: str = Field(min_length = settings.PASSWORD_MIN_LENGTH)

    @field_validator("password")
    @classmethod
    def validate_password_strength(cls, v: str) -> str:
        """
        Validate password meets security requirements
        """
        if len(v.encode("utf-8")) > BCRYPT_MAX_PASSWORD_BYTES:
            raise ValueError(
                f"Password must not be longer than {BCRYPT_MAX_PASSWORD_BYTES} bytes"
            )
        if not re.search(r"[A-Z]", v):
            raise ValueError("Password must contain at least one uppercase letter")
        if not re.search(r"[a-z]", v):
            raise ValueError("Password must contain at least one lowercase letter")
        if not re.search(r"[0-9]", v):
            raise ValueError("Password must contain at least one number")
        return v


class UserLogin(BaseModel):
    """
    Schema for user login request
    """

    email: EmailStr
    password: str


class UserResponse(BaseModel):
    """
    Schema for user data in API responses.
    Excludes sensitive fields like hashed_password.
    """

    model_config = ConfigDict(from_attributes = True)

    id: int
    email: str
    is_active: bool
    created_at: datetime


class TokenResponse(BaseModel):
    """
    Schema for JWT token response
    """

    access_token: str
    token_type: str = "bearer"
