"""
ⒸAngelaMos | 2025
schemas.py

Requests and responses for signing in

Routes use PasswordChange and the two token responses. The other four
belong to no route: login reads a form, refresh reads the cookie, and a
password reset does not exist.

Key exports:
  TokenResponse, TokenWithUserResponse - what refresh and login return
  PasswordChange - current and new password

Connects to:
  field_types.py - rules for passwords and addresses
  user/schemas.py - UserResponse, which login returns with the token
  routes.py, service.py - take and return them
"""

from core.base_schema import BaseSchema
from core.field_types import (
    ExactPassword,
    NewPassword,
    NormalizedEmail,
)
from user.schemas import UserResponse


class LoginRequest(BaseSchema):
    """
    Schema for login request
    """
    email: NormalizedEmail
    password: ExactPassword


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


class RefreshTokenRequest(BaseSchema):
    """
    Schema for refresh token request via body
    """
    refresh_token: str


class PasswordResetRequest(BaseSchema):
    """
    Schema for password reset request
    """
    email: NormalizedEmail


class PasswordResetConfirm(BaseSchema):
    """
    Schema for password reset confirmation
    """
    token: str
    new_password: NewPassword


class PasswordChange(BaseSchema):
    """
    Schema for changing password while authenticated
    """
    current_password: ExactPassword
    new_password: NewPassword
