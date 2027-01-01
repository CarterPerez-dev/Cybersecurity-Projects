"""
©AngelaMos | 2026
schema.py

S() decorator for Pydantic request validation

Validates incoming request data against a Pydantic model and stores
the result on flask.g.validated for the controller to read. Supports
auto (method-driven), query, and body source selection. Raises
ValidationError with structured field-level detail on failure. A body
that is not JSON is refused before that, with a 400 or a 415.

Key exports:
  S - factory returning a decorator; takes a schema class and source param

Connects to:
  core/errors.py - raises ValidationError, described by field_errors
  routes/ - applied to routes that accept request parameters
"""

import functools
import json
from typing import Any, Literal
from collections.abc import Callable

from flask import g, request
from pydantic import (
    BaseModel,
    ValidationError as PydanticValidationError,
)
from werkzeug.exceptions import BadRequest, UnsupportedMediaType

from app.core.errors import ValidationError, field_errors


def S(  # noqa: N802
    schema_class: type[BaseModel],
    source: Literal["auto",
                    "query",
                    "body"] = "auto",
) -> Callable[..., Any]:
    """
    Validate request data with Pydantic and store on g.validated
    """
    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            raw = _extract_data(source)
            try:
                g.validated = schema_class.model_validate(raw)
            except PydanticValidationError as exc:
                raise ValidationError(errors = field_errors(exc)) from exc
            return fn(*args, **kwargs)

        return wrapper

    return decorator


def _extract_data(
    source: Literal["auto",
                    "query",
                    "body"],
) -> Any:
    """
    Pull raw data from the request based on the declared source
    """
    if source == "query":
        return dict(request.args)
    if source == "body":
        return _get_body()
    if source == "auto":
        if request.method in ("GET", "DELETE", "HEAD", "OPTIONS"):
            return dict(request.args)
        return _get_body()
    return {}


def _get_body() -> Any:
    """
    Parse the JSON body, where no body at all stands for no fields
    """
    body = request.get_data()
    if not body:
        return {}
    if not request.is_json:
        raise UnsupportedMediaType("Send the header Content-Type: application/json")
    try:
        return json.loads(body)
    except ValueError as exc:
        raise BadRequest(f"The body is not valid JSON: {exc}") from exc
