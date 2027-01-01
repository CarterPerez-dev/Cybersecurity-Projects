"""
©AngelaMos | 2026
common.py

What the request schemas have in common

Body is the base of everything that arrives as JSON. It refuses what
MongoDB could not store or a browser could not read back. It also refuses
a field the schema does not know, because somebody who mistypes a name
would otherwise get a 200 and believe that something has changed. Page is
the base of every listing.

Key exports:
  Body - base class for JSON bodies
  Page - page number and page size of a listing
  require_plain_name - refuses names that MongoDB reserves or cannot store

Connects to:
  config.py - reads DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE, MAX_PAGE
  schemas/admin.py, alert.py, auth.py, log_event.py, rule.py, scenario.py - build on it
"""

import math
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.config import settings


MAX_DEPTH = 20
MAX_INTEGER = 2**63 - 1


def require_plain_name(name: str) -> str:
    """
    Refuse a field name that means something to MongoDB, or that it cannot store
    """
    if name.startswith("$"):
        raise ValueError(f"the name {name} starts with $, which is reserved")
    if "\0" in name:
        raise ValueError("a name contains a null character")
    return name


def _check_storable(value: Any, depth: int = 0) -> None:
    """
    Walk through a body looking for anything without a form in BSON or JSON
    """
    if depth > MAX_DEPTH:
        raise ValueError(f"nested more than {MAX_DEPTH} levels deep")
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError("contains a number that is not finite")
    if isinstance(value, int) and not -MAX_INTEGER <= value <= MAX_INTEGER:
        raise ValueError("contains a number that does not fit into 64 bits")
    if isinstance(value, str):
        try:
            value.encode()
        except UnicodeEncodeError as exc:
            raise ValueError("contains text that is not valid Unicode") from exc
    elif isinstance(value, dict):
        for name, item in value.items():
            _check_storable(require_plain_name(name), depth)
            _check_storable(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _check_storable(item, depth + 1)


class Body(BaseModel):
    """
    A JSON body that contains nothing but what its schema names
    """
    model_config = ConfigDict(extra = "forbid")

    @model_validator(mode = "before")
    @classmethod
    def require_storable(cls, body: Any) -> Any:
        """
        Refuse what could not be stored, or not be given back as JSON
        """
        _check_storable(body)
        return body


class Page(BaseModel):
    """
    Which part of a listing to return
    """
    page: int = Field(default = 1, ge = 1, le = settings.MAX_PAGE)
    per_page: int = Field(
        default = settings.DEFAULT_PAGE_SIZE,
        ge = 1,
        le = settings.MAX_PAGE_SIZE,
    )
