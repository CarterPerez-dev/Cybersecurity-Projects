"""
ⒸAngelaMos | 2025
schemas.py

Requests and responses for accounts

UserCreate has no role, so nobody can choose one at sign-up. Admins have
two schemas of their own, which can set the role, the status and the
address of an account. No request can set the role unknown, which only
stands for a stored one that this version of the app does not know.

Key exports:
  UserCreate, UserUpdate - sign-up, and what users change themselves
  AdminUserCreate, UserUpdateAdmin - the same for admins
  UserResponse - an account without its password hash

Connects to:
  base_schema.py, field_types.py - shared rules and types
  routes.py, service.py, admin/routes.py - take and return them
  auth/schemas.py - returns UserResponse with the token of a login
"""

from typing import Literal

from pydantic import (
    Field,
    EmailStr,
    field_validator,
)

from config import (
    UserRole,
    FULL_NAME_MAX_LENGTH,
)
from core.base_schema import (
    BaseSchema,
    BaseResponseSchema,
)
from core.field_types import (
    NewPassword,
    NormalizedEmail,
    require_value,
)


AssignableRole = Literal[UserRole.USER, UserRole.COMPANY, UserRole.ADMIN]


class UserCreate(BaseSchema):
    """
    Schema for user registration
    """
    email: NormalizedEmail
    password: NewPassword
    full_name: str | None = Field(default = None, max_length = FULL_NAME_MAX_LENGTH)


class UserUpdate(BaseSchema):
    """
    Schema for updating user profile
    """
    full_name: str | None = Field(default = None, max_length = FULL_NAME_MAX_LENGTH)


class UserUpdateAdmin(UserUpdate):
    """
    Schema for admin updating user
    """
    email: NormalizedEmail | None = None
    is_active: bool | None = None
    is_verified: bool | None = None
    role: AssignableRole | None = None

    refuse_null = field_validator(
        "email",
        "is_active",
        "is_verified",
        "role",
    )(require_value)


class AdminUserCreate(BaseSchema):
    """
    Schema for admin creating a user
    """
    email: NormalizedEmail
    password: NewPassword
    full_name: str | None = Field(default = None, max_length = FULL_NAME_MAX_LENGTH)
    role: AssignableRole = UserRole.USER
    is_active: bool = True
    is_verified: bool = False


class UserResponse(BaseResponseSchema):
    """
    Schema for user API responses
    """
    email: EmailStr
    full_name: str | None
    is_active: bool
    is_verified: bool
    role: UserRole
