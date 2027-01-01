"""
ⒸAngelaMos | 2025
schemas.py

Requests and responses for signing in

Only a password change has a request schema. Login reads a form, refresh
and logout read the cookie.

Key exports:
  TokenResponse, TokenWithUserResponse - what refresh and login return
  PasswordChange - current and new password

Connects to:
  field_types.py - rules for passwords
  user/schemas.py - UserResponse, which login returns with the token
  routes.py, service.py - take and return them
"""

from core.base_schema import BaseSchema
from core.field_types import (
    ExactPassword,
    NewPassword,
)
from user.schemas import UserResponse


class TokenResponse(BaseSchema):
    """
    Schema for token response
    """
    access_token: str
    token_type: str = "bearer"


class TokenWithUserResponse(TokenResponse):
    """
    Schema for login response with user data
    """
    user: UserResponse


class PasswordChange(BaseSchema):
    """
    Schema for changing password while authenticated
    """
    current_password: ExactPassword
    new_password: NewPassword
