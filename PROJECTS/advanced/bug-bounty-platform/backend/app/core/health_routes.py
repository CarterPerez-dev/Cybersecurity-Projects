"""
ⒸAngelaMos | 2025
health_routes.py

Health checks of the backend

/health says that the app is running, which is all the health checks of
the containers ask. /health/detailed also tries the database and Redis
and reports degraded if one of them fails. It answers with status 200
either way, so a monitor has to read the body.

Connects to:
  database.py - opens a connection for the check
  rate_limit.py - STORAGE_OPTIONS, the timeouts for Redis
  common_schemas.py - HealthResponse and HealthDetailedResponse
  factory.py - mounts the router
"""

from fastapi import (
    APIRouter,
    status,
)
import redis.asyncio as redis
from sqlalchemy import text

from config import (
    settings,
    HealthStatus,
)
from .common_schemas import (
    HealthResponse,
    HealthDetailedResponse,
)
from .database import sessionmanager
from .rate_limit import STORAGE_OPTIONS


router = APIRouter(tags = ["health"])


@router.get(
    "/health",
    response_model = HealthResponse,
    status_code = status.HTTP_200_OK,
)
async def health_check() -> HealthResponse:
    """
    Basic health check
    """
    return HealthResponse(
        status = HealthStatus.HEALTHY,
        environment = settings.ENVIRONMENT.value,
        version = settings.APP_VERSION,
    )


@router.get(
    "/health/detailed",
    response_model = HealthDetailedResponse,
    status_code = status.HTTP_200_OK,
)
async def health_check_detailed() -> HealthDetailedResponse:
    """
    Detailed health check including database and Redis connectivity
    """
    db_status = HealthStatus.UNHEALTHY
    redis_status = None

    try:
        async with sessionmanager.connect() as conn:
            await conn.execute(text("SELECT 1"))
            db_status = HealthStatus.HEALTHY
    except Exception:
        db_status = HealthStatus.UNHEALTHY

    if settings.REDIS_URL:
        try:
            async with redis.from_url(str(settings.REDIS_URL), **STORAGE_OPTIONS) as r:
                await r.ping()
            redis_status = HealthStatus.HEALTHY
        except Exception:
            redis_status = HealthStatus.UNHEALTHY

    is_degraded = HealthStatus.UNHEALTHY in (db_status, redis_status)

    return HealthDetailedResponse(
        status = HealthStatus.DEGRADED if is_degraded else HealthStatus.HEALTHY,
        environment = settings.ENVIRONMENT.value,
        version = settings.APP_VERSION,
        database = db_status,
        redis = redis_status,
    )
