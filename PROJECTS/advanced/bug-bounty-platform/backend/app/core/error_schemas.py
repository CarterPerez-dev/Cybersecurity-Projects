"""
ⒸAngelaMos | 2025
error_schemas.py

Shape of an error in the API documentation

ErrorDetail is for the documentation alone. error_response in factory.py
builds the answers by hand, so a new or renamed key has to be changed in
both places. test_errors.py fails if the two differ.

Connects to:
  base_schema.py - inherits BaseSchema
  responses.py - uses ErrorDetail as the model of every error
"""

from typing import ClassVar
from pydantic import Field, ConfigDict
from core.base_schema import BaseSchema


class ErrorDetail(BaseSchema):
    """
    Standard error response format
    """
    detail: str = Field(..., description = "Human readable error message")
    type: str = Field(..., description = "Exception class name")

    model_config: ClassVar[ConfigDict] = ConfigDict(
        json_schema_extra = {
            "examples":
            [{
                "detail": "User with id '123' not found",
                "type": "UserNotFound"
            }]
        }
    )
