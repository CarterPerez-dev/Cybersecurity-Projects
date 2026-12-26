"""
©AngelaMos | 2026
threats.py

Pydantic response models for the /threats endpoints

Severity lists the tiers an event can have, and SeverityFilter
accepts them in any case. GeoInfo holds optional country,
city, lat, lon from GeoIP lookups. ThreatEventResponse is the
full event schema with UUID id, the times of the request
(requested_at) and of its detection (created_at), request
details, threat_score, severity, component_scores, geo info,
matched_rules, model_version, and review status
(from_attributes enabled for ORM conversion). Threat
ListResponse wraps paginated items with total/limit/offset

Connects to:
  api/threats              - response_model for list and
                              detail endpoints,
                              SeverityFilter as query parameter
  services/threat_service  - _to_response builds these
"""

import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, BeforeValidator


Severity = Literal["HIGH", "MEDIUM", "LOW"]
SeverityFilter = Annotated[Severity, BeforeValidator(str.upper)]


class GeoInfo(BaseModel):
    """
    Geographic location data from GeoIP lookup.
    """

    country: str | None = None
    city: str | None = None
    lat: float | None = None
    lon: float | None = None


class ThreatEventResponse(BaseModel):
    """
    Single threat event returned by the API.
    """

    id: uuid.UUID
    created_at: datetime
    requested_at: datetime
    source_ip: str
    request_method: str
    request_path: str
    query_string: str
    status_code: int
    response_size: int
    referer: str
    user_agent: str
    threat_score: float
    severity: Severity
    component_scores: dict[str, float]
    geo: GeoInfo
    matched_rules: list[str] | None = None
    model_version: str | None = None
    reviewed: bool = False
    review_label: str | None = None

    model_config = {"from_attributes": True}


class ThreatListResponse(BaseModel):
    """
    Paginated list of threat events.
    """

    total: int
    limit: int
    offset: int
    items: list[ThreatEventResponse]
