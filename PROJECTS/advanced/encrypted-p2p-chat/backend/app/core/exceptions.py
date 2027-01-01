"""
©AngelaMos | 2026
exceptions.py

Exceptions for what can go wrong while a request is handled

Each type stands for one status code, which exception_handlers.py assigns. The
message is sent to the client, except for a DatabaseError, whose message only
goes to the log. If the reason is that a database is away, the client is told
that much, but not which one.

Key exports:
  AppException - Base class of all of them, which holds the message
  DatabaseError - A database refused something
  DatabaseUnavailableError - One cannot be reached, or takes too long to answer

Connects to:
  exception_handlers.py - turns each type into a response
  auth_service.py, prekey_service.py, surreal_manager.py, outage.py - raise them
  message_service.py, presence_service.py - catch DatabaseError and carry on
  websocket_service.py, websocket.py (api) - tell a socket that one is away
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


class DatabaseUnavailableError(DatabaseError):
    """
    Raised when a database cannot be reached or does not answer in time
    """
    public_message = "The server cannot reach one of its databases right now"


class InvalidDataError(AppException):
    """
    Raised when input data is invalid
    """
