"""
©AngelaMos | 2026
log_event.py

Pydantic schemas for log event endpoints

Covers raw log ingestion (LogIngestRequest with extra-field passthrough),
paginated listing (LogQueryParams), substring search (LogSearchParams),
and forensic pivot lookups (PivotParams).

Key exports:
  LogIngestRequest - raw event ingestion allowing extra metadata fields
  LogQueryParams - listing filters with pagination
  LogSearchParams - search query with pagination
  PivotParams - pivot lookup by IP, username, or hostname
  require_plain_name - refuses field names that MongoDB reserves

Connects to:
  config.py - reads DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE
  routes/logs.py - passed to S()
  schemas/rule.py - calls require_plain_name
"""

import math
from datetime import datetime, UTC
from typing import Annotated, Any

from pydantic import BaseModel, Field, field_validator, model_validator

from app.config import settings


# These end up in every stream message and in the engine's memory, and
# the endpoint takes events from anyone, so their size is bounded
ShortText = Annotated[str, Field(max_length = 256)]
Port = Annotated[int, Field(ge = 0, le = 65_535)]
MAX_EVENT_DEPTH = 20


def require_plain_name(name: str) -> str:
    """
    Refuse a field name that means something to MongoDB

    A dict with $ref and $id comes back from the database as a reference
    to another document, which nothing that reads events or rules expects
    """
    if name.startswith("$"):
        raise ValueError(f"the name {name} starts with $, which is reserved")
    return name


class LogIngestRequest(BaseModel):
    """
    Raw log event submitted for ingestion
    """
    source_type: ShortText
    timestamp: datetime | None = None
    event_type: ShortText | None = None
    source_ip: ShortText | None = None
    dest_ip: ShortText | None = None
    source_port: Port | None = None
    dest_port: Port | None = None
    hostname: ShortText | None = None
    username: ShortText | None = None
    mitre_tactic: ShortText | None = None
    mitre_technique: ShortText | None = None
    message: str | None = None
    metadata: dict[str, Any] | None = None

    model_config = {"extra": "allow"}

    @model_validator(mode = "before")
    @classmethod
    def require_storable(cls, event: Any) -> Any:
        """
        Refuse what we could not store, or not give back as JSON
        """
        _check_storable(event)
        return event

    @field_validator("timestamp")
    @classmethod
    def settle_timestamp(cls, value: datetime | None) -> datetime | None:
        """
        Read a time without an offset as UTC
        """
        if value is None:
            return None
        aware = value if value.tzinfo else value.replace(tzinfo = UTC)
        try:
            return aware.astimezone(UTC)
        except OverflowError as exc:
            raise ValueError("this time does not exist in UTC") from exc


def _check_storable(value: Any, depth: int = 0) -> None:
    """
    Walk through an event looking for broken text, reserved names, endless
    nesting and numbers that have no JSON form

    Python reads 1e999 as infinity and writes it back as Infinity. A
    browser cannot parse that, and loses every other event in the list
    """
    if depth > MAX_EVENT_DEPTH:
        raise ValueError(f"nested more than {MAX_EVENT_DEPTH} levels deep")
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError("contains a number that is not finite")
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


class LogQueryParams(BaseModel):
    """
    Filters for listing log events
    """
    page: int = Field(default = 1, ge = 1)
    per_page: int = Field(
        default = settings.DEFAULT_PAGE_SIZE,
        ge = 1,
        le = settings.MAX_PAGE_SIZE,
    )
    source_type: str | None = None
    severity: str | None = None
    source_ip: str | None = None
    event_type: str | None = None


class LogSearchParams(BaseModel):
    """
    Parameters for substring log search
    """
    q: str = Field(min_length = 1)
    page: int = Field(default = 1, ge = 1)
    per_page: int = Field(
        default = settings.DEFAULT_PAGE_SIZE,
        ge = 1,
        le = settings.MAX_PAGE_SIZE,
    )


class PivotParams(BaseModel):
    """
    Query params for forensic pivot lookups
    """
    ip: str | None = None
    username: str | None = None
    hostname: str | None = None
    page: int = Field(default = 1, ge = 1)
    per_page: int = Field(
        default = settings.DEFAULT_PAGE_SIZE,
        ge = 1,
        le = settings.MAX_PAGE_SIZE,
    )

    @model_validator(mode = "after")
    def require_something_shared(self) -> PivotParams:
        """
        Refuse a pivot that does not say what the events have in common
        """
        if not self.shared():
            raise ValueError("Give an ip, a username or a hostname")
        return self

    def shared(self) -> dict[str, str]:
        """
        The values the wanted events have in common, by field
        """
        wanted = {
            "source_ip": self.ip,
            "username": self.username,
            "hostname": self.hostname,
        }
        return {name: value for name, value in wanted.items() if value}
