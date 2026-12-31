"""
©AngelaMos | 2026
threats.py

Threat event endpoints with filtering and pagination

GET /threats lists events with optional severity (422 for one
that does not exist), source_ip, which is the beginning of an
address (422 if no address begins like that), since/until
datetime filters on the time of the request, and limit/offset
pagination (100 at most, and OFFSET_MAX, the largest number
that PostgreSQL takes). GET /threats/{threat_id} fetches a
single event by UUID, returning 404 if not found. Both need
the API key and delegate to threat_service for database
queries

Connects to:
  deps.py                 - get_session, require_api_key
  schemas/threats         - ThreatEventResponse,
                             ThreatListResponse,
                             SeverityFilter, SourceIpFilter
  services/threat_service - get_threats, get_threat_by_id
"""

import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_session, require_api_key
from app.schemas.threats import (
    SeverityFilter,
    SourceIpFilter,
    ThreatEventResponse,
    ThreatListResponse,
)
from app.services import threat_service


OFFSET_MAX = 2**63 - 1

router = APIRouter(
    prefix = "/threats",
    tags = ["threats"],
    dependencies = [Depends(require_api_key)],
)


@router.get("", response_model = ThreatListResponse)
async def list_threats(
    session: AsyncSession = Depends(get_session,
                                    scope = "function"),
    limit: int = Query(50,
                       ge = 1,
                       le = 100),
    offset: int = Query(0,
                        ge = 0,
                        le = OFFSET_MAX),
    severity: SeverityFilter | None = Query(None),
    source_ip: SourceIpFilter | None = Query(None),
    since: datetime | None = Query(None),
    until: datetime | None = Query(None),
) -> ThreatListResponse:
    """
    List threat events with optional filters and pagination
    """
    return await threat_service.get_threats(
        session,
        limit,
        offset,
        severity,
        source_ip,
        since,
        until,
    )


@router.get("/{threat_id}", response_model = ThreatEventResponse)
async def get_threat(
    threat_id: uuid.UUID,
    session: AsyncSession = Depends(get_session,
                                    scope = "function"),
) -> ThreatEventResponse:
    """
    Fetch a single threat event by ID
    """
    result = await threat_service.get_threat_by_id(session, threat_id)
    if result is None:
        raise HTTPException(status_code = 404, detail = "Threat event not found")
    return result
