"""
ⒸAngelaMos | 2025
health_routes.py

Health checks of the backend

/health says that the app is running, which is all the health checks of
the containers ask. /health/detailed also tries the database and Redis,
both at the same time, and reports degraded if one of them fails or does
not answer in time. The reason is in the log. It answers with status 200
either way, so a monitor has to read the body.

Connects to:
  database.py - opens a connection for the check
  rate_limit.py - STORAGE_OPTIONS, the timeouts for Redis
  logging.py - get_logger, and reason_of for the log
  common_schemas.py - HealthResponse and HealthDetailedResponse
  factory.py - mounts the router
"""

import asyncio
from collections.abc import Awaitable

from fastapi import (
    APIRouter,
    status,
)
import redis.asyncio as redis
from sqlalchemy import text

from config import (
    settings,
    HEALTH_CHECK_TIMEOUT_SECONDS,
    HealthStatus,
)
from .common_schemas import (
    HealthResponse,
    HealthDetailedResponse,
)
from .database import sessionmanager
from .logging import get_logger, reason_of
from .rate_limit import STORAGE_OPTIONS


logger = get_logger(__name__)

router = APIRouter(tags = ["health"])


async def ask_database() -> None:
    """
    Fail unless PostgreSQL answers a query
    """
    async with sessionmanager.connect() as connection:
        await connection.execute(text("SELECT 1"))


async def ask_redis() -> None:
    """
    Fail unless Redis answers a ping
    """
    async with redis.from_url(str(settings.REDIS_URL), **STORAGE_OPTIONS) as client:
        await client.ping()


async def status_of(component: str, answer: Awaitable[None]) -> HealthStatus:
    """
    Wait a few seconds for a component, and log the reason if it fails
    """
    try:
        async with asyncio.timeout(HEALTH_CHECK_TIMEOUT_SECONDS):
            await answer
    except Exception as error:
        logger.error(
            "health_check_failed",
            component = component,
            reason = reason_of(error),
        )
        return HealthStatus.UNHEALTHY
    return HealthStatus.HEALTHY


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
    checks = [status_of("database", ask_database())]
    if settings.REDIS_URL:
        checks.append(status_of("redis", ask_redis()))
    db_status, *others = await asyncio.gather(*checks)

    is_degraded = HealthStatus.UNHEALTHY in (db_status, *others)

    return HealthDetailedResponse(
        status = HealthStatus.DEGRADED if is_degraded else HealthStatus.HEALTHY,
        environment = settings.ENVIRONMENT.value,
        version = settings.APP_VERSION,
        database = db_status,
        redis = others[0] if others else None,
    )
