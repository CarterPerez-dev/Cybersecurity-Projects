"""
©AngelaMos | 2026
threat_service.py

Threat event CRUD service for database persistence and
retrieval

get_threats builds a filtered, paginated query with
optional severity, source_ip, since/until datetime
filters, newest request first. created_at orders events of
the same second, the precision of the nginx log, so that
pages neither overlap nor leave one out. get_threat_by_id
fetches a single event by UUID. create_threat_event
persists a ScoredRequest as a ThreatEvent with full
request context, GeoIP data, feature vector, matched
rules, the versions of the models that scored it, and
severity classification. The query string and the referer
are stored as far as the rules inspect them, so the payload
that matched is there to be read, with the values of
credential parameters masked. _to_response converts
ThreatEvent ORM models to ThreatEventResponse schemas
with nested GeoInfo

Connects to:
  models/threat_event     - ThreatEvent table operations
  schemas/threats         - ThreatEventResponse, GeoInfo,
                             ThreatListResponse
  core/redaction          - redact_query, redact_url
  core/features/matcher   - MAX_INSPECTED_CHARS
  core/detection/ensemble - classify_severity for create
  core/enrichment/geoip   - GeoResult without a location
  core/ingestion/pipeline - ScoredRequest input type
  api/threats             - called from list/detail
                             endpoints
  core/alerts/dispatcher  - called on MEDIUM+ dispatch
"""

import uuid
from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlmodel import col

from app.core.detection.ensemble import classify_severity
from app.core.enrichment.geoip import GeoResult
from app.core.features.matcher import MAX_INSPECTED_CHARS
from app.core.ingestion.pipeline import ScoredRequest
from app.core.redaction import redact_query, redact_url
from app.models.threat_event import (
    REQUEST_METHOD_LENGTH,
    RESPONSE_SIZE_MAX,
    SOURCE_IP_LENGTH,
    ThreatEvent,
)
from app.schemas.threats import (
    GeoInfo,
    Severity,
    ThreatEventResponse,
    ThreatListResponse,
)


def _to_response(event: ThreatEvent) -> ThreatEventResponse:
    """
    Convert a ThreatEvent DB model to an API response schema.
    """
    return ThreatEventResponse(
        id = event.id,
        created_at = event.created_at,
        requested_at = event.requested_at,
        source_ip = event.source_ip,
        request_method = event.request_method,
        request_path = event.request_path,
        query_string = event.query_string,
        status_code = event.status_code,
        response_size = event.response_size,
        referer = event.referer,
        user_agent = event.user_agent,
        threat_score = event.threat_score,
        severity = event.severity,  # type: ignore[arg-type]
        component_scores = event.component_scores,
        geo = GeoInfo(
            country = event.geo_country,
            country_name = event.geo_country_name,
            city = event.geo_city,
            lat = event.geo_lat,
            lon = event.geo_lon,
            asn = event.geo_asn,
            org = event.geo_org,
            source = event.geo_source,  # type: ignore[arg-type]
        ),
        matched_rules = event.matched_rules,
        model_version = event.model_version,
        reviewed = event.reviewed,
        review_label = event.review_label,
    )


async def get_threats(
    session: AsyncSession,
    limit: int = 50,
    offset: int = 0,
    severity: Severity | None = None,
    source_ip: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
) -> ThreatListResponse:
    """
    Query threat events with optional filters, returning a paginated response.
    """
    query = select(ThreatEvent)
    count_query = select(func.count()).select_from(ThreatEvent)

    if severity:
        query = query.where(
            ThreatEvent.severity == severity)  # type: ignore[arg-type]
        count_query = count_query.where(
            ThreatEvent.severity == severity)  # type: ignore[arg-type]
    if source_ip:
        query = query.where(
            ThreatEvent.source_ip == source_ip)  # type: ignore[arg-type]
        count_query = count_query.where(
            ThreatEvent.source_ip == source_ip)  # type: ignore[arg-type]
    if since:
        query = query.where(ThreatEvent.requested_at
                            >= since)  # type: ignore[arg-type]
        count_query = count_query.where(ThreatEvent.requested_at
                                        >= since)  # type: ignore[arg-type]
    if until:
        query = query.where(ThreatEvent.requested_at
                            <= until)  # type: ignore[arg-type]
        count_query = count_query.where(ThreatEvent.requested_at
                                        <= until)  # type: ignore[arg-type]

    query = query.order_by(
        col(ThreatEvent.requested_at).desc(),
        col(ThreatEvent.created_at).desc(),
    )
    query = query.offset(offset).limit(limit)

    total = (await session.execute(count_query)).scalar_one()
    rows = (await session.execute(query)).scalars().all()

    return ThreatListResponse(
        total = total,
        limit = limit,
        offset = offset,
        items = [_to_response(row) for row in rows],
    )


async def get_threat_by_id(
    session: AsyncSession,
    threat_id: uuid.UUID,
) -> ThreatEventResponse | None:
    """
    Fetch a single threat event by its UUID.
    """
    result = await session.get(ThreatEvent, threat_id)
    if result is None:
        return None
    return _to_response(result)


async def create_threat_event(
    session: AsyncSession,
    scored: ScoredRequest,
) -> ThreatEvent:
    """
    Persist a scored request as a threat event in the database,
    cutting values the client controls down to what their columns hold
    and masking credentials
    """
    geo = scored.geo or GeoResult()
    event = ThreatEvent(
        requested_at = scored.entry.timestamp,
        source_ip = scored.entry.ip[: SOURCE_IP_LENGTH],
        request_method = scored.entry.method[: REQUEST_METHOD_LENGTH],
        request_path = scored.entry.path,
        query_string = redact_query(scored.entry.query_string,
                                    MAX_INSPECTED_CHARS),
        status_code = scored.entry.status_code,
        response_size = min(scored.entry.response_size,
                            RESPONSE_SIZE_MAX),
        referer = redact_url(scored.entry.referer,
                             MAX_INSPECTED_CHARS),
        user_agent = scored.entry.user_agent,
        threat_score = scored.final_score,
        severity = classify_severity(scored.final_score),
        component_scores = {
            **scored.rule_result.component_scores,
            **(scored.ml_scores or {}),
        },
        geo_country = geo.country,
        geo_country_name = geo.country_name,
        geo_city = geo.city,
        geo_lat = geo.lat,
        geo_lon = geo.lon,
        geo_asn = geo.asn,
        geo_org = geo.org,
        geo_source = geo.source,
        feature_vector = scored.feature_vector,
        matched_rules = (scored.rule_result.matched_rules or None),
        model_version = scored.model_version,
    )
    session.add(event)
    await session.flush()
    return event
