"""
©AngelaMos | 2026
stats_service.py

Threat statistics aggregation service computing time-
windowed metrics from stored events

get_stats accepts a TimeRange (1h, 6h, 24h, 7d, 30d)
mapped to timedeltas via _RANGE_MAP, queries the events whose
request was sent since the cutoff, and returns a
StatsResponse with total count, severity breakdown
(HIGH/MEDIUM/LOW counts via GROUP BY), top 10 source IPs, and
top 10 attacked paths ordered by frequency

Not every detected threat is stored. The dispatcher holds
repeats of a scan back, and the database can refuse an event.
count_unstored counts those in Redis, with one hash per day
that has a number for each minute, and get_stats adds them to
the stored ones. They are counted by the time of the request,
like the stored ones, and are kept as long as the longest
range reaches. Without Redis, only stored threats are known

Connects to:
  models/threat_event    - ThreatEvent queries
  schemas/stats          - StatsResponse, SeverityBreakdown,
                            IPStatEntry, PathStatEntry,
                            TimeRange
  api/stats              - called from GET /stats endpoint
  core/alerts/dispatcher - calls count_unstored
"""

import logging
from datetime import datetime, timedelta, UTC

import redis.asyncio as aioredis
from redis.exceptions import RedisError
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.threat_event import ThreatEvent
from app.schemas.stats import (
    IPStatEntry,
    PathStatEntry,
    SeverityBreakdown,
    StatsResponse,
    TimeRange,
)


_RANGE_MAP: dict[TimeRange,
                 timedelta] = {
                     "1h": timedelta(hours = 1),
                     "6h": timedelta(hours = 6),
                     "24h": timedelta(hours = 24),
                     "7d": timedelta(days = 7),
                     "30d": timedelta(days = 30),
                 }

_UNSTORED_KEY = "threats:unstored:{:%Y-%m-%d}"
_UNSTORED_FIELD = "{:%H:%M}"
_UNSTORED_TTL = max(_RANGE_MAP.values())

logger = logging.getLogger(__name__)


async def count_unstored(redis_client: aioredis.Redis[str], moment: datetime) -> None:
    """
    Count a threat that was detected in a request of this time and is not stored
    """
    moment = moment.astimezone(UTC)
    key = _UNSTORED_KEY.format(moment)
    update = redis_client.pipeline()
    update.hincrby(key, _UNSTORED_FIELD.format(moment))
    update.expire(key, _UNSTORED_TTL)
    await update.execute()


async def _unstored_since(
    redis_client: aioredis.Redis[str] | None,
    cutoff: datetime,
) -> int:
    """
    Number of threats that were detected since the cutoff and are not stored,
    as far as Redis can tell
    """
    if redis_client is None:
        return 0
    days = (datetime.now(UTC).date() - cutoff.date()).days + 1
    reads = redis_client.pipeline()
    for day in range(days):
        reads.hgetall(_UNSTORED_KEY.format(cutoff + timedelta(days = day)))
    try:
        first_day, *later_days = await reads.execute()
    except RedisError as exc:
        logger.warning("Statistics without the threats that are not stored: %s", exc)
        return 0

    first_minute = _UNSTORED_FIELD.format(cutoff)
    counts = [count for minute, count in first_day.items() if minute >= first_minute]
    for minutes in later_days:
        counts += minutes.values()
    return sum(map(int, counts))


async def get_stats(
    session: AsyncSession,
    redis_client: aioredis.Redis[str] | None,
    time_range: TimeRange = "24h",
) -> StatsResponse:
    """
    Compute aggregate threat statistics for a given time window
    """
    cutoff = datetime.now(UTC) - _RANGE_MAP[time_range]

    base = select(ThreatEvent).where(ThreatEvent.requested_at
                                     >= cutoff)  # type: ignore[arg-type]

    total_q = select(func.count()).select_from(base.subquery())
    total = (await session.execute(total_q)).scalar_one()

    sev_q = (
        select(ThreatEvent.severity,
               func.count())  # type: ignore[call-overload]
        .where(ThreatEvent.requested_at >= cutoff).group_by(
            ThreatEvent.severity))
    sev_rows = (await session.execute(sev_q)).all()
    sev_map = {row[0]: row[1] for row in sev_rows}

    ip_q = (
        select(ThreatEvent.source_ip,
               func.count().label("cnt"))  # type: ignore[call-overload]
        .where(ThreatEvent.requested_at >= cutoff).group_by(
            ThreatEvent.source_ip).order_by(func.count().desc()).limit(10))
    ip_rows = (await session.execute(ip_q)).all()

    path_q = (
        select(ThreatEvent.request_path,
               func.count().label("cnt"))  # type: ignore[call-overload]
        .where(ThreatEvent.requested_at >= cutoff).group_by(
            ThreatEvent.request_path).order_by(func.count().desc()).limit(10))
    path_rows = (await session.execute(path_q)).all()

    return StatsResponse(
        time_range = time_range,
        threats_stored = total,
        threats_detected = total + await _unstored_since(redis_client,
                                                         cutoff),
        severity_breakdown = SeverityBreakdown(
            high = sev_map.get("HIGH",
                               0),
            medium = sev_map.get("MEDIUM",
                                 0),
            low = sev_map.get("LOW",
                              0),
        ),
        top_source_ips = [
            IPStatEntry(source_ip = row[0],
                        count = row[1]) for row in ip_rows
        ],
        top_attacked_paths = [
            PathStatEntry(path = row[0],
                          count = row[1]) for row in path_rows
        ],
    )
