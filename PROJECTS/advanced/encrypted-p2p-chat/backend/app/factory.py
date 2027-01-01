"""
©AngelaMos | 2026
factory.py

Builds the FastAPI app and says what starts and stops with it

create_app() puts the middleware, the exception handlers and the four routers
together and adds the routes / and /health. On startup the app connects to Redis
and SurrealDB, marks everybody offline, and starts the task that delivers
messages. PostgreSQL is opened by the first query. The schema at /openapi.json,
and with it the pages /docs and /redoc, exists in development only.

/health asks the three databases at the same time. One that has not answered
after HEALTH_TIMEOUT_SECONDS counts as down, so the answer comes while whoever
asks is still waiting. All other HTTP routes are given up in time as well.

Connects to:
  auth.py, encryption.py, rooms.py, websocket.py (api) - the routers
  message_service.py - deliver_forever() runs until shutdown
  Base.py, redis_manager.py, surreal_manager.py - what /health asks
  outage.py - give_up_in_time() for every route that asks a database
  exception_handlers.py - registers its handlers on the app
  main.py, conftest.py - use create_app() for uvicorn and for the tests
"""

import asyncio
import contextlib
import logging
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware

from app.api.auth import router as auth_router
from app.api.encryption import router as encryption_router
from app.api.rooms import router as rooms_router
from app.api.websocket import router as websocket_router
from app.config import (
    APP_DESCRIPTION,
    APP_STATUS,
    APP_VERSION,
    GZIP_MINIMUM_SIZE,
    HEALTH_TIMEOUT_SECONDS,
    settings,
)
from app.core.exception_handlers import register_exception_handlers
from app.core.outage import give_up_in_time
from app.core.rate_limit import limiter
from app.core.redis_manager import redis_manager
from app.core.surreal_manager import surreal_db
from app.models.Base import engine, is_database_healthy
from app.schemas.common import (
    HealthResponse,
    RootResponse,
)
from app.services.message_service import message_service


logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None]:
    """
    Connect to Redis and SurrealDB, then deliver messages until shutdown
    """
    logger.info("Starting %s in %s mode", settings.APP_NAME, settings.ENV)
    await redis_manager.connect()
    await surreal_db.connect()
    await surreal_db.clear_presence()
    delivery = asyncio.create_task(message_service.deliver_forever())

    yield

    delivery.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await delivery
    await redis_manager.disconnect()
    await surreal_db.disconnect()
    await engine.dispose()


def create_app() -> FastAPI:
    """
    Create and configure the FastAPI application instance
    """
    app = FastAPI(
        title = settings.APP_NAME,
        description = APP_DESCRIPTION,
        version = APP_VERSION,
        openapi_url = "/openapi.json" if settings.is_development else None,
        lifespan = lifespan,
    )

    app.state.limiter = limiter

    app.add_middleware(
        CORSMiddleware,
        allow_origins = settings.CORS_ORIGINS,
        allow_credentials = True,
        allow_methods = ["*"],
        allow_headers = ["*"],
        expose_headers = ["*"],
    )

    app.add_middleware(GZipMiddleware, minimum_size = GZIP_MINIMUM_SIZE)

    register_exception_handlers(app)

    @app.get("/", tags = ["root"])
    async def root() -> RootResponse:
        """
        Root endpoint returning API status
        """
        return RootResponse(
            app = settings.APP_NAME,
            version = APP_VERSION,
            status = APP_STATUS,
            environment = settings.ENV,
        )

    @app.get("/health", tags = ["health"])
    async def health(response: Response) -> HealthResponse:
        """
        Report on each database, failing when any of them is unreachable
        """
        checks = {
            "postgres": asyncio.ensure_future(is_database_healthy()),
            "redis": asyncio.ensure_future(redis_manager.is_healthy()),
            "surrealdb": asyncio.ensure_future(surreal_db.is_healthy()),
        }
        await asyncio.wait(checks.values(), timeout = HEALTH_TIMEOUT_SECONDS)
        services = {
            name: check.done() and check.result()
            for name, check in checks.items()
        }
        for check in checks.values():
            check.cancel()
        healthy = all(services.values())
        if not healthy:
            response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return HealthResponse(
            status = "healthy" if healthy else "unhealthy",
            services = services,
        )

    in_time = [Depends(give_up_in_time, scope = "function")]
    app.include_router(auth_router, dependencies = in_time)
    app.include_router(rooms_router, dependencies = in_time)
    app.include_router(encryption_router, dependencies = in_time)
    app.include_router(websocket_router)

    return app
