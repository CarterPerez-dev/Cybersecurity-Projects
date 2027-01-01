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
  needs_rehash() - whether BCRYPT_ROUNDS has changed since a hash was made
  create_access_token(), decode_token() - sign a token, or check one

Connects to:
  config.py - work for a hash, and key, algorithm, and lifetime of a token
  auth_service.py - hashes at sign-up, checks, rehashes, and signs at login
  dependencies.py - decodes the token of a request
"""

from datetime import UTC, datetime, timedelta

import bcrypt
import jwt

from config import BCRYPT_MAX_PASSWORD_BYTES, settings


def hash_password(password: str) -> str:
    """
    Hash a plain text password using bcrypt
    """
    password_bytes = password.encode("utf-8")
    salt = bcrypt.gensalt(settings.BCRYPT_ROUNDS)
    hashed = bcrypt.hashpw(password_bytes, salt)
    return hashed.decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """
    Verify a plain text password against a hashed password

    A password that bcrypt cannot hash, or UTF-8 cannot encode, belongs to no
    stored hash. It is a wrong one, and no reason for an error
    """
    password_bytes = plain_password.encode("utf-8", "surrogatepass")
    hashed_bytes = hashed_password.encode("utf-8")

    if len(password_bytes) > BCRYPT_MAX_PASSWORD_BYTES:
        return False

    return bcrypt.checkpw(password_bytes, hashed_bytes)


def needs_rehash(hashed_password: str) -> bool:
    """
    Check if a hash took another number of rounds than the settings ask for
    """
    _, _version, rounds, _salt_and_hash = hashed_password.split("$")
    return int(rounds) != settings.BCRYPT_ROUNDS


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
        expire = datetime.now(UTC) + expires_delta
    else:
        expire = datetime.now(UTC) + timedelta(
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
    except jwt.InvalidTokenError as e:
        raise ValueError(f"Invalid token: {str(e)}") from e
