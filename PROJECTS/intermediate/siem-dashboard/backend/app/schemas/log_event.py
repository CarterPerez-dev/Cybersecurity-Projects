"""
©AngelaMos | 2026
log_event.py

Pydantic schemas for log event endpoints

Covers raw log ingestion (LogIngestRequest with extra-field passthrough),
paginated listing (LogQueryParams), substring search (LogSearchParams),
and forensic pivot lookups (PivotParams). Anyone may send events, and the
limit of ShortText keeps them from filling the memory of Redis.

Key exports:
  LogIngestRequest - raw event ingestion allowing extra metadata fields
  LogQueryParams - listing filters with pagination
  LogSearchParams - search query with pagination
  PivotParams - pivot lookup by IP, username, or hostname

Connects to:
  schemas/common.py - extends Body and Page
  routes/logs.py - passed to S()
"""

from datetime import datetime, UTC
from typing import Annotated, Any

from pydantic import ConfigDict, Field, field_validator, model_validator

from app.schemas.common import Body, Page


ShortText = Annotated[str, Field(max_length = 256)]
Port = Annotated[int, Field(ge = 0, le = 65_535)]


class LogIngestRequest(Body):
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

    model_config = ConfigDict(extra = "allow")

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


class LogQueryParams(Page):
    """
    Filters for listing log events
    """
    source_type: str | None = None
    severity: str | None = None
    source_ip: str | None = None
    event_type: str | None = None


class LogSearchParams(Page):
    """
    Parameters for substring log search
    """
    q: str = Field(min_length = 1)

    @field_validator("q")
    @classmethod
    def require_searchable(cls, value: str) -> str:
        """
        Refuse the one character that no regular expression of MongoDB can contain
        """
        if "\0" in value:
            raise ValueError("contains a null character")
        return value


class PivotParams(Page):
    """
    Query params for forensic pivot lookups
    """
    ip: str | None = None
    username: str | None = None
    hostname: str | None = None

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
