"""
©AngelaMos | 2026
health.py

Health and readiness probe endpoints for container
orchestration

GET /health returns liveness status with uptime_seconds,
pipeline_running flag, and per-stage pipeline_stats
counters (parsed/enriched/scored/dispatched with error
counts). GET /ready checks database
connectivity (SELECT 1) and Redis ping, and returns 503 if
either is down. It also reports whether the nginx log can be
read and whether models are loaded. The backend is ready
without them, because it scores lines sent to /ingest/batch,
and the rules work alone. Both endpoints read from app.state
set during lifespan

Connects to:
  factory.py            - app.state.startup_time,
                           pipeline_running, db_engine,
                           tailer
  core/redis_manager    - redis_manager.ping()
  core/ingestion/tailer - LogTailer.is_reading
"""

import time

from fastapi import APIRouter, Request, Response
from sqlalchemy import text

from app.core.redis_manager import redis_manager


router = APIRouter()


@router.get("/health")
async def health(request: Request) -> dict[str, object]:
    """
    Liveness probe — returns 200 if the process is alive.
    """
    uptime = time.monotonic() - request.app.state.startup_time
    pipeline = getattr(request.app.state, "pipeline", None)
    return {
        "status": "healthy",
        "uptime_seconds": round(uptime,
                                2),
        "pipeline_running": request.app.state.pipeline_running,
        "pipeline_stats": pipeline.stats if pipeline else {},
    }


@router.get("/ready")
async def ready(request: Request, response: Response) -> dict[str, object]:
    """
    Readiness probe — checks all service dependencies.
    """
    redis_ok = await _check_redis()
    database_ok = await _check_database(request)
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
    Ping Redis and return connectivity status.
    """
    return await redis_manager.ping()


async def _check_database(request: Request) -> bool:
    """
    Verify database engine is connected and responsive.
    """
    engine = getattr(request.app.state, "db_engine", None)
    if engine is None:
        return False
    try:
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        return True
    except Exception:
        return False
