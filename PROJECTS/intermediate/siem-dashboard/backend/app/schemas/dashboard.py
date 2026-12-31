"""
©AngelaMos | 2026
dashboard.py

Pydantic schemas for dashboard query endpoints

Minimal schemas for timeline and top-sources endpoints carrying the
window and limit parameters with sensible defaults from config.
TimelineParams also refuses a period that takes too many buckets.

Key exports:
  TimelineParams - hours window and bucket size for timeline aggregation
  TopSourcesParams - result count limit for top source IPs

Connects to:
  config.py - reads the TIMELINE_* and TOP_SOURCES_* settings
  routes/dashboard.py - passed to S()
"""

from typing import Self

from pydantic import BaseModel, Field, model_validator

from app.config import settings


class TimelineParams(BaseModel):
    """
    Query params for event timeline aggregation
    """
    hours: int = Field(
        default = settings.TIMELINE_DEFAULT_HOURS,
        ge = 1,
        le = settings.TIMELINE_MAX_HOURS,
    )
    bucket_minutes: int = Field(
        default = settings.TIMELINE_BUCKET_MINUTES,
        ge = 1,
        le = settings.TIMELINE_MAX_HOURS * 60,
    )

    @model_validator(mode = "after")
    def limit_buckets(self) -> Self:
        """
        Keep the chart to a size a browser can draw
        """
        if self.hours * 60 // self.bucket_minutes > settings.TIMELINE_MAX_BUCKETS:
            raise ValueError("Use larger buckets for a period this long")
        return self


class TopSourcesParams(BaseModel):
    """
    Query params for top source IPs
    """
    limit: int = Field(
        default = settings.TOP_SOURCES_LIMIT,
        ge = 1,
        le = settings.TOP_SOURCES_MAX,
    )
