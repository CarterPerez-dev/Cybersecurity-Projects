"""
ⒸAngelaMos | 2025
base_schema.py

Rules that all request and response schemas share

BaseSchema trims every text except passwords, refuses NUL characters and
can be filled from a model instance. Decimal values are sent as JSON
numbers. The docstring of a schema class is its description in the API
documentation, so whoever changes one changes what readers see there.

Key exports:
  BaseSchema - parent of all schemas
  BaseResponseSchema - adds id, created_at and updated_at

Connects to:
  common_schemas.py, error_schemas.py - inherit from it
  schemas.py of each module - inherits from it
"""

from typing import Any
from collections.abc import Callable
from decimal import Decimal
from uuid import UUID
from datetime import datetime

from pydantic import (
    BaseModel,
    ConfigDict,
    field_serializer,
    field_validator,
)


class BaseSchema(BaseModel):
    """
    Base schema with common configuration
    """
    model_config = ConfigDict(
        from_attributes = True,
        str_strip_whitespace = True,
    )

    @field_validator('*')
    @classmethod
    def refuse_nul(cls, value: Any) -> Any:
        """
        Refuse NUL characters, which PostgreSQL cannot store in text
        """
        if isinstance(value, str) and "\x00" in value:
            raise ValueError("Text must not contain NUL characters")
        return value

    @field_serializer('*', mode = 'wrap', when_used = 'json')
    def serialize_decimals(
        self,
        value: Any,
        nxt: Callable[[Any],
                      Any],
        _info: Any,
    ) -> Any:
        """
        Serialize Decimal fields as float for JSON compatibility
        """
        if isinstance(value, Decimal):
            return float(value)
        return nxt(value)


class BaseResponseSchema(BaseSchema):
    """
    Base schema for API responses with common fields
    """
    id: UUID
    created_at: datetime
    updated_at: datetime | None = None
