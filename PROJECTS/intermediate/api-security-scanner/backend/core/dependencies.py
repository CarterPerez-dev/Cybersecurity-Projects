"""
ⒸAngelaMos | 2025
dependencies.py

FastAPI dependency injection functions

get_current_user() turns the bearer token of a request into its user. A valid
signature is not enough: the account must still exist and be active, so a
deactivated user is locked out at once. A token names the account by its ID
and its address, and both have to fit. The address can belong to a new account
once the old one is deleted, and a database that is made anew or restored from
a backup gives the same ID to somebody else. Every refusal is a 401, because
the frontend drops the stored token on that status and on no other.

Key exports:
  get_current_user() - returns the user as UserResponse, or answers 401

Connects to:
  scans.py - all four routes depend on it
  security.py - decode_token() checks signature and expiry
  user_repository.py - finds the account by the ID in the token
  database.py - get_db() opens the session
"""

from fastapi import (
    Depends,
    HTTPException,
    status,
)
from fastapi.security import (
    HTTPAuthorizationCredentials,
    HTTPBearer,
)
from sqlalchemy.orm import Session
from .security import decode_token
from .database import get_db
from repositories.user_repository import UserRepository
from schemas.user_schemas import UserResponse


security = HTTPBearer()


def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
) -> UserResponse:
    """
    FastAPI dependency to extract and verify the current authenticated user
    """
    try:
        payload = decode_token(credentials.credentials)
        user_id = int(payload.get("sub", ""))

        user = UserRepository.get_by_id(db, user_id)

        if not user or user.email != payload.get("email"):
            raise HTTPException(
                status_code = status.HTTP_401_UNAUTHORIZED,
                detail = "User not found",
                headers = {"WWW-Authenticate": "Bearer"},
            )

        if not user.is_active:
            raise HTTPException(
                status_code = status.HTTP_401_UNAUTHORIZED,
                detail = "Account is inactive",
                headers = {"WWW-Authenticate": "Bearer"},
            )

        return UserResponse.model_validate(user)

    except ValueError:
        raise HTTPException(
            status_code = status.HTTP_401_UNAUTHORIZED,
            detail = "Invalid authentication credentials",
            headers = {"WWW-Authenticate": "Bearer"},
        ) from None
