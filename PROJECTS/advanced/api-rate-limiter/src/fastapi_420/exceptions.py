"""
ⒸAngelaMos | 2025
exceptions.py

Exception hierarchy for rate limiting failures

The signature exception is EnhanceYourCalm, which returns HTTP 420
("Enhance Your Calm", from the Twitter API) when a client exceeds
their limit. Flood protection and a storage without a free connection
answer with it, too. Below that, domain-specific errors cover storage
failures and configuration mistakes. Each carries its context in a
details dict. A rule that cannot be parsed is a plain ValueError.

Key exports:
  HTTP_420_ENHANCE_YOUR_CALM - status code constant (420)
  EnhanceYourCalm - the HTTP 420 response exception
  StorageError, StorageConnectionError - backend failures
  StorageBusyError - a backend that works but cannot take more requests
  ConfigurationError - options that cannot work

Connects to:
  types.py - imports StorageType for error context
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from fastapi import HTTPException

from fastapi_420.types import RETRY_AFTER, StorageType

if TYPE_CHECKING:
    from fastapi_420.types import RateLimitResult


HTTP_420_ENHANCE_YOUR_CALM = 420


class RateLimitError(Exception):
    """
    Base exception for rate limiting errors
    """
    def __init__(self, message: str, details: dict[str, Any] | None = None) -> None:
        self.message = message
        self.details = details or {}
        super().__init__(self.message)


class EnhanceYourCalm(HTTPException):
    """
    HTTP 420 response - the signature rate limit response

    Without include_headers it still says when to come back, because a
    client that does not know that would try again at once
    """
    def __init__(
        self,
        result: RateLimitResult | None = None,
        message: str = "Enhance your calm",
        detail: str = "Rate limit exceeded. Take a breather.",
        headers: dict[str,
                      str] | None = None,
        include_headers: bool = True,
    ) -> None:
        limit_info = result.headers if result else {}
        final_headers = {
            name: value
            for name, value in limit_info.items()
            if include_headers or name == RETRY_AFTER
        }
        if headers:
            final_headers.update(headers)

        super().__init__(
            status_code = HTTP_420_ENHANCE_YOUR_CALM,
            detail = {
                "message": message,
                "detail": detail,
                "limit_info": limit_info,
            },
            headers = final_headers if final_headers else None,
        )
        self.result = result


class StorageError(RateLimitError):
    """
    Raised when storage backend operations fail
    """
    def __init__(
        self,
        operation: str,
        backend: StorageType | None = None,
        original_error: Exception | None = None,
    ) -> None:
        self.operation = operation
        self.backend = backend
        self.original_error = original_error
        backend_name = backend.value if backend else "unknown"
        super().__init__(
            message = f"Storage operation '{operation}' failed on {backend_name}",
            details = {
                "operation": operation,
                "backend": backend_name,
                "error": str(original_error) if original_error else None,
            },
        )


class StorageConnectionError(StorageError):
    """
    Raised when unable to connect to storage backend
    """
    def __init__(
        self,
        backend: StorageType,
        original_error: Exception | None = None,
    ) -> None:
        super().__init__(
            operation = "connect",
            backend = backend,
            original_error = original_error,
        )


class StorageBusyError(StorageError):
    """
    Raised when a storage backend works, but had no connection free in time

    That is not an outage. The limiter rejects the request, because
    counting it somewhere else would give the client a second budget
    """
    def __init__(
        self,
        operation: str,
        backend: StorageType,
        connections: int,
        waited: float,
    ) -> None:
        self.waited = waited
        super().__init__(
            operation = operation,
            backend = backend,
            original_error = TimeoutError(
                f"no connection was free for {waited} seconds, with a maximum of "
                f"{connections}"
            ),
        )


class ConfigurationError(RateLimitError, ValueError):
    """
    Raised when rate limiter configuration is invalid

    It is a ValueError, like the one for a limit that cannot be parsed,
    because pydantic only turns these into errors of the settings
    """
    def __init__(self, reason: str) -> None:
        super().__init__(
            message = f"Invalid configuration: {reason}",
            details = {"reason": reason},
        )
