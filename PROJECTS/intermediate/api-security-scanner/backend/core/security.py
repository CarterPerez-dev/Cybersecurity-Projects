"""
ⒸAngelaMos | 2025
security.py

Security utilities for password hashing and JWT token management

Passwords go through bcrypt, which makes a new salt for each and is slow on
purpose. A token holds what the caller passes in and the time it expires.
decode_token() accepts the algorithm from the settings and no other, which
rules out unsigned tokens, and raises ValueError for everything it refuses.

Key exports:
  hash_password(), verify_password() - for passwords up to 72 bytes
  create_access_token(), decode_token() - sign a token, or check one

Connects to:
  config.py - signing key, algorithm, and lifetime of a token
  auth_service.py - hashes at sign-up, checks and signs at login
  dependencies.py - decodes the token of a request
"""

from datetime import (
    datetime,
    timedelta,
)
import bcrypt
from jose import JWTError, jwt

from config import BCRYPT_MAX_PASSWORD_BYTES, settings


def hash_password(password: str) -> str:
    """
    Hash a plain text password using bcrypt
    """
    password_bytes = password.encode("utf-8")
    salt = bcrypt.gensalt()
    hashed = bcrypt.hashpw(password_bytes, salt)
    return hashed.decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """
    Verify a plain text password against a hashed password

    No stored hash belongs to a password bcrypt cannot hash, and checkpw
    raises an error for one
    """
    password_bytes = plain_password.encode("utf-8")
    hashed_bytes = hashed_password.encode("utf-8")

    if len(password_bytes) > BCRYPT_MAX_PASSWORD_BYTES:
        return False

    return bcrypt.checkpw(password_bytes, hashed_bytes)


def create_access_token(
    data: dict[str,
               str],
    expires_delta: timedelta | None = None
) -> str:
    """
    Create a JWT access token
    """
    to_encode = data.copy()

    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(
            minutes = settings.ACCESS_TOKEN_EXPIRE_MINUTES
        )

    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(
        to_encode,
        settings.SECRET_KEY,
        algorithm = settings.ALGORITHM
    )
    return encoded_jwt


def decode_token(token: str) -> dict[str, str]:
    """
    Decode and verify a JWT token
    """
    try:
        payload = jwt.decode(
            token,
            settings.SECRET_KEY,
            algorithms = [settings.ALGORITHM]
        )
        return payload
    except JWTError as e:
        raise ValueError(f"Invalid token: {str(e)}") from e
