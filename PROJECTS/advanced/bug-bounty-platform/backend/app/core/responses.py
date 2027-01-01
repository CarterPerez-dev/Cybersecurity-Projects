"""
ⒸAngelaMos | 2025
responses.py

Error responses for the API documentation

A route merges the constants it needs into its responses argument. They
document what can come back and do not change it.

Key exports:
  AUTH_401, FORBIDDEN_403, NOT_FOUND_404, CONFLICT_409 - one status each

Connects to:
  error_schemas.py - ErrorDetail is the model of all four
  routes.py of each module - merges them into responses
"""

from typing import Any

from .error_schemas import ErrorDetail


AUTH_401: dict[int | str,
               dict[str,
                    Any]] = {
                        401: {
                            "model": ErrorDetail,
                            "description": "Authentication failed"
                        },
                    }

FORBIDDEN_403: dict[int | str,
                    dict[str,
                         Any]] = {
                             403: {
                                 "model": ErrorDetail,
                                 "description": "Permission denied"
                             },
                         }

NOT_FOUND_404: dict[int | str,
                    dict[str,
                         Any]] = {
                             404: {
                                 "model": ErrorDetail,
                                 "description": "Resource not found"
                             },
                         }

CONFLICT_409: dict[int | str,
                   dict[str,
                        Any]] = {
                            409: {
                                "model": ErrorDetail,
                                "description": "Resource conflict"
                            },
                        }
