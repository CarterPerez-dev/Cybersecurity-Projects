"""
©AngelaMos | 2025
auth_service.py

Authentication service for user registration and login

An unknown address and a wrong password get the same message after the same
work, and only the right password reveals that an account is inactive. After
a change of BCRYPT_ROUNDS the work differs for each account until its next
login, which hashes the password anew. A sign-up does say that an address is
taken. The token carries the ID and the address of the account, and a later
request only finds its user if both fit.

Key exports:
  AuthService - sign-up and login

Connects to:
  auth.py - calls it from both routes
  user_repository.py - finds and creates accounts, and stores a new hash
  security.py - hashes and checks passwords, signs the token
  user_schemas.py - what goes in and what comes out
  config.py - ACCESS_TOKEN_EXPIRE_MINUTES, and BCRYPT_ROUNDS
"""

from __future__ import annotations

from datetime import timedelta
from secrets import token_urlsafe
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from fastapi import HTTPException, status

from config import settings
from core.security import (
    create_access_token,
    hash_password,
    needs_rehash,
    verify_password,
)
from schemas.user_schemas import (
    TokenResponse,
    UserCreate,
    UserLogin,
    UserResponse,
)
from repositories.user_repository import UserRepository


HASH_OF_AN_UNKNOWN_ACCOUNT = hash_password(token_urlsafe())


class AuthService:
    """
    User registration, login, and token generation
    """
    @staticmethod
    def register_user(db: Session, user_data: UserCreate) -> UserResponse:
        """
        Register a new user

        The unique index on the address tells if it is taken. A query before
        the insert cannot: two requests at once would both find it free.

        Args:
            db: Database session
            user_data: User registration data

        Returns:
            UserResponse: Created user data
        """
        hashed_password = hash_password(user_data.password)

        try:
            user = UserRepository.create_user(
                db = db,
                email = user_data.email,
                hashed_password = hashed_password,
            )
        except IntegrityError:
            db.rollback()
            raise HTTPException(
                status_code = status.HTTP_400_BAD_REQUEST,
                detail = "Email already registered",
            ) from None

        return UserResponse.model_validate(user)

    @staticmethod
    def login_user(db: Session, login_data: UserLogin) -> TokenResponse:
        """
        Authenticate user and generate access token

        A password is checked even if nobody has the address. Without that
        the quick answer would tell which addresses have an account. Only
        here is the password known that a new hash takes, so this is where an
        account follows a change of BCRYPT_ROUNDS.

        Args:
            db: Database session
            login_data: User login credentials

        Returns:
            TokenResponse: JWT access token
        """
        user = UserRepository.get_by_email(db, login_data.email)
        stored_hash = user.hashed_password if user else HASH_OF_AN_UNKNOWN_ACCOUNT
        is_right = verify_password(login_data.password, stored_hash)

        if not user or not is_right:
            raise HTTPException(
                status_code = status.HTTP_401_UNAUTHORIZED,
                detail = "Invalid email or password",
            )

        if not user.is_active:
            raise HTTPException(
                status_code = status.HTTP_403_FORBIDDEN,
                detail = "Account is inactive",
            )

        if needs_rehash(user.hashed_password):
            hashed_password = hash_password(login_data.password)
            UserRepository.update_password_hash(db, user.id, hashed_password)

        access_token = create_access_token(
            data = {
                "sub": str(user.id),
                "email": user.email
            },
            expires_delta = timedelta(minutes = settings.ACCESS_TOKEN_EXPIRE_MINUTES),
        )

        return TokenResponse(access_token = access_token, token_type = "bearer")
