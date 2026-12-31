"""
©AngelaMos | 2026
stats.py

Threat statistics endpoint returning aggregated metrics
for a configurable time window

GET /stats accepts a range query parameter (default
"24h", 422 for a range that is not in TimeRange) and
delegates to stats_service.get_stats for database
aggregation, returning a StatsResponse. It needs the API key

Connects to:
  deps.py                - get_session, require_api_key
  core/redis_manager     - client for the threats that are
                            not stored
  schemas/stats          - StatsResponse model, TimeRange
  services/stats_service - get_stats business logic
"""

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_session, require_api_key
from app.core.redis_manager import redis_manager
from app.schemas.stats import StatsResponse, TimeRange
from app.services import stats_service


router = APIRouter(
    prefix = "/stats",
    tags = ["stats"],
    dependencies = [Depends(require_api_key)],
)


@router.get("", response_model = StatsResponse)
async def get_stats(
    session: AsyncSession = Depends(get_session,
                                    scope = "function"),
    time_range: TimeRange = Query("24h",
                                  alias = "range"),
) -> StatsResponse:
    """
    Aggregate threat statistics for a given time window
    """
    return await stats_service.get_stats(session, redis_manager.client, time_range)
