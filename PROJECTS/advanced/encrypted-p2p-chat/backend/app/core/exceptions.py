"""
©AngelaMos | 2026
exceptions.py

Exceptions for what can go wrong while a request is handled

Each type stands for one status code, which exception_handlers.py assigns. The
message is sent to the client, except for a DatabaseError, whose message only
goes to the log.

Key exports:
  AppException - Base class of all of them, which holds the message
  DatabaseError - A database refused something or could not be reached

Connects to:
  exception_handlers.py - turns each type into a response
  auth_service.py, prekey_service.py, surreal_manager.py - raise them
  message_service.py, presence_service.py - catch DatabaseError and carry on
"""


class AppException(Exception):
    """
    Base application exception
    """
    def __init__(self, message: str) -> None:
        """
        Initialize exception with message
        """
        self.message = message
        super().__init__(self.message)


class UserExistsError(AppException):
    """
    Raised when attempting to create a user that already exists
    """


class UserNotFoundError(AppException):
    """
    Raised when user cannot be found
    """


class UserInactiveError(AppException):
    """
    Raised when user account is inactive
    """


class CredentialNotFoundError(AppException):
    """
    Raised when credential cannot be found
    """


class CredentialVerificationError(AppException):
    """
    Raised when credential verification fails
    """


class ChallengeExpiredError(AppException):
    """
    Raised when WebAuthn challenge has expired or not found
    """


class DatabaseError(AppException):
    """
    Raised when database operation fails
    """


class AuthenticationError(AppException):
    """
    Raised when authentication fails
    """


class InvalidDataError(AppException):
    """
    Raised when input data is invalid
    """
