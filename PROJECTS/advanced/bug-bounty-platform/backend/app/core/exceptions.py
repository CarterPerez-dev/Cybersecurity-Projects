"""
ⒸAngelaMos | 2025
exceptions.py

Errors of the app, each with its HTTP status

A service raises one of these and leaves the answer to the handler in
factory.py, which sends the message and the name of the class. Whatever
else an exception holds, such as extra or field, is not sent. A 429 is
raised by slowapi, and a 404 for an unknown path by the framework.

Key exports:
  BaseAppException - parent of all, with status 500 by default
  ResourceNotFound, ConflictError, ValidationError - 404, 409 and 422
  AuthenticationError, PermissionDenied - 401 and 403
  DatabaseUnavailable - 503, while PostgreSQL does not answer

Connects to:
  factory.py - answers with the status of the exception
  database.py, core/dependencies.py, service.py of each module - raise them
"""

from typing import Any


class BaseAppException(Exception):
    """
    Base exception for all application specific errors
    """
    def __init__(
        self,
        message: str,
        status_code: int = 500,
        extra: dict[str,
                    Any] | None = None,
    ) -> None:
        self.message = message
        self.status_code = status_code
        self.extra = extra or {}
        super().__init__(self.message)


class ResourceNotFound(BaseAppException):
    """
    Raised when a requested resource does not exist
    """
    def __init__(
        self,
        resource: str,
        identifier: str | int,
        extra: dict[str,
                    Any] | None = None,
    ) -> None:
        super().__init__(
            message = f"{resource} with id '{identifier}' not found",
            status_code = 404,
            extra = extra,
        )
        self.resource = resource
        self.identifier = identifier


class ConflictError(BaseAppException):
    """
    Raised when an operation conflicts with existing state
    """
    def __init__(
        self,
        message: str,
        extra: dict[str,
                    Any] | None = None,
    ) -> None:
        super().__init__(message = message, status_code = 409, extra = extra)


class DatabaseUnavailable(BaseAppException):
    """
    Raised when PostgreSQL is gone, hangs or takes no connection
    """
    def __init__(self, extra: dict[str, Any] | None = None) -> None:
        super().__init__(
            message = "The database does not answer, please try again later",
            status_code = 503,
            extra = extra,
        )


class ValidationError(BaseAppException):
    """
    Raised when input validation fails outside of Pydantic
    """
    def __init__(
        self,
        message: str,
        field: str | None = None,
        extra: dict[str,
                    Any] | None = None,
    ) -> None:
        super().__init__(message = message, status_code = 422, extra = extra)
        self.field = field


class AuthenticationError(BaseAppException):
    """
    Raised when authentication fails
    """
    def __init__(
        self,
        message: str = "Authentication failed",
        extra: dict[str,
                    Any] | None = None,
    ) -> None:
        super().__init__(message = message, status_code = 401, extra = extra)


class TokenError(AuthenticationError):
    """
    Raised when an access token or a refresh token is not accepted
    """
    def __init__(
        self,
        message: str = "Invalid or expired token",
        extra: dict[str,
                    Any] | None = None,
    ) -> None:
        super().__init__(message = message, extra = extra)


class TokenRevokedError(TokenError):
    """
    Raised when a revoked token is used
    """
    def __init__(self, extra: dict[str, Any] | None = None) -> None:
        super().__init__(message = "Token has been revoked", extra = extra)


class PermissionDenied(BaseAppException):
    """
    Raised when user lacks required permissions
    """
    def __init__(
        self,
        message: str = "Permission denied",
        required_permission: str | None = None,
        extra: dict[str,
                    Any] | None = None,
    ) -> None:
        super().__init__(message = message, status_code = 403, extra = extra)
        self.required_permission = required_permission


class UserNotFound(ResourceNotFound):
    """
    Raised when a user is not found
    """
    def __init__(
        self,
        identifier: str | int,
        extra: dict[str,
                    Any] | None = None,
    ) -> None:
        super().__init__(resource = "User", identifier = identifier, extra = extra)


class EmailAlreadyExists(ConflictError):
    """
    Raised when attempting to register with an existing email
    """
    def __init__(self, email: str, extra: dict[str, Any] | None = None) -> None:
        super().__init__(
            message = f"Email '{email}' is already registered",
            extra = extra,
        )
        self.email = email


class LastAdmin(ConflictError):
    """
    Raised when a change would leave nobody who can administer the platform
    """
    def __init__(self, extra: dict[str, Any] | None = None) -> None:
        super().__init__(
            message = "The platform needs at least one active admin",
            extra = extra
        )


class InvalidCredentials(AuthenticationError):
    """
    Raised when login credentials are invalid
    """
    def __init__(self, extra: dict[str, Any] | None = None) -> None:
        super().__init__(message = "Invalid email or password", extra = extra)


class InactiveUser(AuthenticationError):
    """
    Raised when the access token of a deactivated account is used
    """
    def __init__(self, extra: dict[str, Any] | None = None) -> None:
        super().__init__(message = "User account is inactive", extra = extra)


class ProgramNotFound(ResourceNotFound):
    """
    Raised when a program is not found
    """
    def __init__(
        self,
        identifier: str | int,
        extra: dict[str,
                    Any] | None = None,
    ) -> None:
        super().__init__(resource = "Program", identifier = identifier, extra = extra)


class SlugAlreadyExists(ConflictError):
    """
    Raised when attempting to create a program with existing slug
    """
    def __init__(self, slug: str, extra: dict[str, Any] | None = None) -> None:
        super().__init__(
            message = f"Program with slug '{slug}' already exists",
            extra = extra,
        )
        self.slug = slug


class AssetNotFound(ResourceNotFound):
    """
    Raised when an asset is not found
    """
    def __init__(
        self,
        identifier: str | int,
        extra: dict[str,
                    Any] | None = None,
    ) -> None:
        super().__init__(resource = "Asset", identifier = identifier, extra = extra)


class TooManyAssets(ValidationError):
    """
    Raised when a program already has as many assets as it can have
    """
    def __init__(self, limit: int, extra: dict[str, Any] | None = None) -> None:
        super().__init__(
            message = f"A program can have at most {limit} assets",
            extra = extra
        )


class NotProgramOwner(PermissionDenied):
    """
    Raised when user tries to modify a program they don't own
    """
    def __init__(self, extra: dict[str, Any] | None = None) -> None:
        super().__init__(
            message = "You are not the owner of this program",
            extra = extra
        )


class ReportNotFound(ResourceNotFound):
    """
    Raised when a report is not found
    """
    def __init__(
        self,
        identifier: str | int,
        extra: dict[str,
                    Any] | None = None,
    ) -> None:
        super().__init__(resource = "Report", identifier = identifier, extra = extra)


class NotReportOwner(PermissionDenied):
    """
    Raised when user tries to modify a report they don't own
    """
    def __init__(self, extra: dict[str, Any] | None = None) -> None:
        super().__init__(
            message = "You are not the owner of this report",
            extra = extra
        )


class ReportClosed(ConflictError):
    """
    Raised when the text of a report should change after the company has decided about it
    """
    def __init__(self, extra: dict[str, Any] | None = None) -> None:
        super().__init__(
            message = "This report is closed, its text can no longer be changed",
            extra = extra
        )


class ProgramNotActive(ValidationError):
    """
    Raised when trying to submit to an inactive program
    """
    def __init__(self, extra: dict[str, Any] | None = None) -> None:
        super().__init__(
            message = "This program is not accepting submissions",
            extra = extra
        )


class CannotSubmitToOwnProgram(ValidationError):
    """
    Raised when user tries to submit a report to their own program
    """
    def __init__(self, extra: dict[str, Any] | None = None) -> None:
        super().__init__(
            message = "You cannot submit reports to your own program",
            extra = extra
        )


class NotAnOriginalReport(ValidationError):
    """
    Raised when a report is linked to one that it cannot be a duplicate of
    """
    def __init__(self, extra: dict[str, Any] | None = None) -> None:
        super().__init__(
            message = "A duplicate must point to another report in the same program "
            "that is not a duplicate itself",
            extra = extra
        )


class InvalidStatusTransition(ValidationError):
    """
    Raised when an invalid status transition is attempted
    """
    def __init__(
        self,
        current: str,
        target: str,
        extra: dict[str,
                    Any] | None = None
    ) -> None:
        super().__init__(
            message = f"Cannot transition from '{current}' to '{target}'",
            extra = extra
        )
