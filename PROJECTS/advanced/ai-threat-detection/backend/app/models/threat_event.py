"""
©AngelaMos | 2026
threat_event.py

SQLModel table for detected threat events with full
request context and ML metadata

ThreatEvent stores requested_at, source_ip, request_method,
request_path, query_string and referer (both with
credentials masked), status_code, response_size, user_agent,
threat_score, severity, component_scores (JSON), geo fields
(country, city, lat, lon, number and owner of the network,
and the publisher of these data), feature_vector (JSON float
array), matched_rules (JSON string array), model_version,
reviewed flag, and review_label for analyst feedback.
Indexed on requested_at, source_ip, severity, threat_score,
and a partial index on reviewed=FALSE for triage queries.
SOURCE_IP_LENGTH, REQUEST_METHOD_LENGTH, and
RESPONSE_SIZE_MAX are the limits PostgreSQL enforces on
values that come straight from the request

requested_at is the time in the log line, created_at the time
at which the backend detected the threat, also if the event had
to wait for PostgreSQL afterwards. They are far apart when an
old log is replayed or a backlog is read

Connects to:
  models/base               - inherits TimestampedModel
  services/threat_service   - creates and reads events
  services/training_service - training data source for
                               retrain
  core/alerts/dispatcher    - persisted on MEDIUM+ severity
"""

from datetime import datetime

from sqlalchemy import (
    BigInteger,
    Column,
    DateTime,
    Float,
    Index,
    JSON,
    SmallInteger,
    text,
)
from sqlmodel import Field

from app.models.base import TimestampedModel


SOURCE_IP_LENGTH = 45
REQUEST_METHOD_LENGTH = 10
RESPONSE_SIZE_MAX = 2**31 - 1


class ThreatEvent(TimestampedModel, table = True):
    """
    Primary table for detected threat events
    """

    __tablename__ = "threat_events"
    __table_args__ = (
        Index("idx_threat_events_requested_at",
              "requested_at"),
        Index("idx_threat_events_source_ip",
              "source_ip"),
        Index("idx_threat_events_severity",
              "severity"),
        Index("idx_threat_events_score",
              "threat_score"),
        Index(
            "idx_threat_events_reviewed",
            "reviewed",
            postgresql_where = text("reviewed = FALSE"),
        ),
    )

    requested_at: datetime = Field(sa_type = DateTime(timezone = True))
    source_ip: str = Field(max_length = SOURCE_IP_LENGTH)
    request_method: str = Field(max_length = REQUEST_METHOD_LENGTH)
    request_path: str
    query_string: str = Field(
        default = "",
        sa_column_kwargs = {"server_default": text("''")},
    )
    status_code: int = Field(sa_column = Column(SmallInteger, nullable = False))
    response_size: int
    referer: str = Field(
        default = "",
        sa_column_kwargs = {"server_default": text("''")},
    )
    user_agent: str
    threat_score: float = Field(sa_column = Column(Float, nullable = False))
    severity: str = Field(max_length = 6)
    component_scores: dict[str,
                           float] = Field(sa_column = Column(JSON,
                                                             nullable = False))
    geo_country: str | None = Field(default = None, max_length = 2)
    geo_country_name: str | None = Field(default = None)
    geo_city: str | None = Field(default = None, max_length = 255)
    geo_lat: float | None = Field(default = None)
    geo_lon: float | None = Field(default = None)
    geo_asn: int | None = Field(default = None, sa_type = BigInteger)
    geo_org: str | None = Field(default = None)
    geo_source: str | None = Field(default = None, max_length = 20)
    feature_vector: list[float] = Field(sa_column = Column(JSON, nullable = False))
    matched_rules: list[str] | None = Field(
        default = None,
        sa_column = Column(JSON,
                           nullable = True)
    )
    model_version: str | None = Field(default = None, max_length = 64)
    reviewed: bool = Field(default = False)
    review_label: str | None = Field(default = None, max_length = 20)
