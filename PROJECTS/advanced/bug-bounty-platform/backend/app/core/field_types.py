"""
©AngelaMos | 2026
field_types.py

Types with rules that several schemas share

Every way to set a password uses NewPassword, and every email address
passes NormalizedEmail. Passwords keep outer spaces, because login gets
them as typed. The frontend repeats the password rules in auth.types.ts.

Key exports:
  NewPassword, ExactPassword - a password to set, and one to compare
  NormalizedEmail, normalize_email - lowercase address, as type and as function
  ProgramSlug, Cents, require_value - slugs, amounts, fields that refuse null

Connects to:
  constants.py - lengths, slug pattern and largest integer
  config.py, auth/service.py - check ADMIN_EMAIL and the address at login
  program/routes.py, schemas.py of each module - use the types
"""

from typing import Annotated, Any

from pydantic import (
    AfterValidator,
    EmailStr,
    Field,
    StringConstraints,
    TypeAdapter,
    ValidationError,
)

from .constants import (
    INTEGER_MAX,
    PASSWORD_MAX_LENGTH,
    PASSWORD_MIN_LENGTH,
    PROGRAM_SLUG_MAX_LENGTH,
    PROGRAM_SLUG_PATTERN,
)


def require_password_strength(password: str) -> str:
    """
    Ensure password has minimum complexity
    """
    if not any(c.isupper() for c in password):
        raise ValueError("Password must contain at least one uppercase letter")
    if not any(c.islower() for c in password):
        raise ValueError("Password must contain at least one lowercase letter")
    if not any(c.isdigit() for c in password):
        raise ValueError("Password must contain at least one digit")
    return password


def require_value(value: Any) -> Any:
    """
    Refuse null for a field that an update can leave out but not clear
    """
    if value is None:
        raise ValueError("This cannot be null, leave the field out to keep its value")
    return value


Cents = Annotated[int, Field(ge = 0, le = INTEGER_MAX)]

ProgramSlug = Annotated[str,
                        StringConstraints(
                            max_length = PROGRAM_SLUG_MAX_LENGTH,
                            pattern = PROGRAM_SLUG_PATTERN,
                        )]

NormalizedEmail = Annotated[EmailStr, AfterValidator(str.lower)]

ExactPassword = Annotated[str,
                          StringConstraints(
                              strip_whitespace = False,
                              max_length = PASSWORD_MAX_LENGTH,
                          )]

NewPassword = Annotated[ExactPassword,
                        StringConstraints(min_length = PASSWORD_MIN_LENGTH),
                        AfterValidator(require_password_strength)]

_email_adapter: TypeAdapter[str] = TypeAdapter(NormalizedEmail)


def normalize_email(address: str) -> str | None:
    """
    Return an address the way accounts store it, or None if it is not one
    """
    try:
        return _email_adapter.validate_python(address)
    except ValidationError:
        return None
