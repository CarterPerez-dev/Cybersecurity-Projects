"""
©AngelaMos | 2026
endpoint.py

endpoint() decorator for auth, role enforcement, and error boundary

Wraps route handlers with JWT extraction and user loading onto flask.g,
optional role checking against g.current_user.role, and a catch-all
exception handler that returns JSON 500 instead of an HTML traceback. A
database that is gone or too slow is a 503 or a 504 with a reason. For a
write, MongoEngine reports an error of its own, and the reason is the error
that led to it.

Loading the account is the first question to MongoDB and has the short
limit of every operation, so a server that is gone or hangs is noticed
there. What the handler asks after that may take MONGO_QUERY_SECONDS in
total, because a query over many events can really need them.

Key exports:
  endpoint - factory returning a decorator; params are auth_required and roles

Connects to:
  config.py - reads MONGO_QUERY_SECONDS
  core/auth.py - calls decode_access_token, extract_bearer_token
  core/errors.py - raises its errors for sessions, roles and databases; catches AppError
  models/User.py - loads user by ID from JWT sub claim
  routes/ - applied to every route handler
"""

import functools
from typing import Any
from collections.abc import Callable, Sequence

import pymongo
import structlog
from flask import g, jsonify
from mongoengine import OperationError
from pymongo.errors import ConnectionFailure, ExecutionTimeout, NetworkTimeout
from werkzeug.exceptions import HTTPException

from app.config import settings
from app.core.errors import (
    AppError,
    AuthenticationError,
    ForbiddenError,
    TooSlowError,
    UnavailableError,
)
from app.core.auth import decode_access_token, extract_bearer_token
from app.models.User import User


logger = structlog.get_logger()


def endpoint(
    auth_required: bool = True,
    roles: Sequence[str] | None = None,
) -> Callable[...,
              Any]:
    """
    Outermost decorator that provides auth extraction, role gating,
    and an error boundary
    """
    effective_auth = auth_required or roles is not None

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            try:
                _resolve_auth(effective_auth)
                if roles is not None:
                    _enforce_roles(roles)
                budget = settings.MONGO_QUERY_SECONDS if effective_auth else None
                with pymongo.timeout(budget):
                    return fn(*args, **kwargs)
            except (AppError, HTTPException):
                raise
            except Exception as exc:
                outage = _database_outage(exc)
                if outage is not None:
                    logger.error(
                        "database_unavailable",
                        endpoint = fn.__name__,
                        error = str(exc),
                    )
                    raise outage from exc
                logger.exception(
                    "unhandled_error",
                    endpoint = fn.__name__,
                )
                return jsonify({
                    "error": "InternalServerError",
                    "message": "Internal server error",
                }), 500

        return wrapper

    return decorator


def _database_outage(exc: Exception) -> AppError | None:
    """
    Tell if MongoDB is too slow or gone, and None if something else failed
    """
    reason = exc.__context__ if isinstance(exc, OperationError) else exc
    if isinstance(reason, NetworkTimeout | ExecutionTimeout):
        return TooSlowError()
    if isinstance(reason, ConnectionFailure):
        return UnavailableError()
    return None


def _resolve_auth(required: bool) -> None:
    """
    Extract JWT and load user onto flask g or raise if required

    The account is read from the database on every request, so a
    deactivated user is locked out at once instead of when the token
    they still hold expires
    """
    g.current_user = None
    token = extract_bearer_token()
    if not token:
        if required:
            raise AuthenticationError()
        return

    try:
        payload = decode_access_token(token)
    except Exception as exc:
        if required:
            raise AuthenticationError("Invalid or expired token") from exc
        return

    user = User.get_or_none(payload["sub"])
    if user is None or not user.is_active:
        if required:
            raise AuthenticationError("Account is unknown or deactivated")
        return
    g.current_user = user


def _enforce_roles(allowed: Sequence[str]) -> None:
    """
    Verify the authenticated user holds one of the required roles
    """
    user = g.current_user
    if user is None or user.role not in allowed:
        raise ForbiddenError()
