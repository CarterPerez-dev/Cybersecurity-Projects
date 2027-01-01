"""
©AngelaMos | 2026
health.py

Health and readiness probe endpoints for container
orchestration

GET /health returns liveness status with uptime_seconds,
pipeline_running flag, and per-stage pipeline_stats
counters (parsed/enriched/scored/dispatched with error
counts, and store_errors for the events that the database
refused later). GET /ready asks PostgreSQL and Redis a question
at the same time, and returns 503 if either does not answer.
Both have about two seconds for it, so the caller learns which
one it is before the healthcheck in the compose files gives up.
It also reports whether the nginx log can be read and whether
models are loaded. The backend is ready without them, because
it scores lines sent to /ingest/batch, and the rules work
alone. Both endpoints read from app.state set during lifespan

Connects to:
  factory.py            - app.state.startup_time,
                           pipeline_running, pipeline,
                           dispatcher, database, tailer
  core/alerts/
    dispatcher          - AlertDispatcher.store_errors
  core/database         - Database.answers()
  core/redis_manager    - redis_manager.ping()
  core/ingestion/tailer - LogTailer.is_reading
"""

import asyncio
import time

from fastapi import APIRouter, Request, Response

from app.core.database import Database
from app.core.redis_manager import redis_manager


router = APIRouter()


@router.get("/health")
async def health(request: Request) -> dict[str, object]:
    """
    Liveness probe — returns 200 if the process is alive
    """
    uptime = time.monotonic() - request.app.state.startup_time
    pipeline = getattr(request.app.state, "pipeline", None)
    stats = {}
    if pipeline is not None:
        store_errors = request.app.state.dispatcher.store_errors
        stats = {**pipeline.stats, "store_errors": store_errors}
    return {
        "status": "healthy",
        "uptime_seconds": round(uptime,
                                2),
        "pipeline_running": request.app.state.pipeline_running,
        "pipeline_stats": stats,
    }


@router.get("/ready")
async def ready(request: Request, response: Response) -> dict[str, object]:
    """
    Readiness probe — checks all service dependencies
    """
    database_ok, redis_ok = await asyncio.gather(
        _check_database(request),
        _check_redis(),
    )
    tailer = getattr(request.app.state, "tailer", None)
    log_ok = tailer is not None and tailer.is_reading

    checks = {
        "database": "ok" if database_ok else "error",
        "redis": "ok" if redis_ok else "error",
        "log": "ok" if log_ok else "error",
        "models_loaded": getattr(request.app.state,
                                 "models_loaded",
                                 False),
    }

    all_ok = database_ok and redis_ok

    if not all_ok:
        response.status_code = 503

    return {
        "status": "ready" if all_ok else "not_ready",
        "checks": checks,
    }


async def _check_redis() -> bool:
    """
    Ping Redis and return connectivity status
    """
    return await redis_manager.ping()


async def _check_database(request: Request) -> bool:
    """
    Verify that there is a database, and that it is responsive
    """
    database: Database | None = getattr(request.app.state, "database", None)
    return database is not None and await database.answers()
