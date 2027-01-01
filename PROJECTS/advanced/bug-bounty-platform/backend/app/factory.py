"""
ⒸAngelaMos | 2025
factory.py

Builds the FastAPI application

create_app puts together CORS, correlation IDs, the default rate limit,
the handlers that turn errors into JSON, and the routers of all modules.
Logging and the database engines are set up when the app starts. The
paths of the modules begin with /v1, because nginx takes /api off before
it passes a request on.

Connects to:
  __main__.py - calls create_app for the server
  correlation.py, rate_limit.py - middleware, and the limit for every route
  exceptions.py - answers a BaseAppException with its status and message
  database.py, logging.py - set up in lifespan
  health_routes.py, routes.py of each module - the routers
"""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import (
    Depends,
    FastAPI,
    Request,
    status,
)
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from config import (
    settings,
    API_PREFIX,
    PYDANTIC_MESSAGE_PREFIX,
)
from core.database import sessionmanager
from core.exceptions import BaseAppException
from core.logging import configure_logging
from core.rate_limit import limiter
from middleware.correlation import CorrelationIdMiddleware
from core.common_schemas import AppInfoResponse
from core.health_routes import router as health_router
from user.routes import router as user_router
from auth.routes import router as auth_router
from admin.routes import router as admin_router
from program.routes import router as program_router
from report.routes import router as report_router


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """
    Application lifespan handler for startup and shutdown
    """
    configure_logging()
    sessionmanager.init(str(settings.DATABASE_URL))
    yield
    await sessionmanager.close()


OPENAPI_TAGS = [
    {
        "name": "root",
        "description": "API information"
    },
    {
        "name": "health",
        "description": "Health check endpoints"
    },
    {
        "name": "auth",
        "description": "Authentication and authorization"
    },
    {
        "name": "users",
        "description": "User registration and profile management"
    },
    {
        "name": "programs",
        "description": "Bug bounty program management"
    },
    {
        "name": "reports",
        "description": "Vulnerability report submission and triage"
    },
    {
        "name": "admin",
        "description": "Admin only operations"
    },
]


def create_app() -> FastAPI:
    """
    Application factory
    """
    app = FastAPI(
        title = settings.APP_NAME,
        summary = settings.APP_SUMMARY,
        description = settings.APP_DESCRIPTION,
        version = settings.APP_VERSION,
        contact = {
            "name": settings.APP_CONTACT_NAME,
            "email": settings.APP_CONTACT_EMAIL,
        },
        license_info = {
            "name": settings.APP_LICENSE_NAME,
            "url": settings.APP_LICENSE_URL,
        },
        openapi_tags = OPENAPI_TAGS,
        dependencies = [Depends(limiter.apply_default)],
        lifespan = lifespan,
        openapi_url = "/openapi.json",
        docs_url = "/docs",
        redoc_url = "/redoc",
    )

    app.add_middleware(CorrelationIdMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins = settings.CORS_ORIGINS,
        allow_credentials = settings.CORS_ALLOW_CREDENTIALS,
        allow_methods = settings.CORS_ALLOW_METHODS,
        allow_headers = settings.CORS_ALLOW_HEADERS,
    )

    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

    @app.exception_handler(BaseAppException)
    async def app_exception_handler(
        request: Request,
        exc: BaseAppException,
    ) -> JSONResponse:
        """
        Turn an exception of the app into a JSON response with its status
        """
        return JSONResponse(
            status_code = exc.status_code,
            content = {
                "detail": exc.message,
                "type": exc.__class__.__name__,
            },
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        """
        Describe rejected input without repeating it

        It can be a password, or a value like NaN that a JSON response cannot contain
        """
        return JSONResponse(
            status_code = status.HTTP_422_UNPROCESSABLE_CONTENT,
            content = {
                "detail": [
                    {
                        "loc": error["loc"],
                        "msg": error["msg"].removeprefix(PYDANTIC_MESSAGE_PREFIX),
                        "type": error["type"],
                    } for error in exc.errors()
                ]
            },
        )

    @app.get("/", response_model = AppInfoResponse, tags = ["root"])
    async def root(request: Request) -> AppInfoResponse:
        return AppInfoResponse(
            name = settings.APP_NAME,
            version = settings.APP_VERSION,
            environment = settings.ENVIRONMENT.value,
            docs_url = f"{request.scope['root_path']}{app.docs_url}",
        )

    app.include_router(health_router)
    app.include_router(admin_router, prefix = API_PREFIX)
    app.include_router(auth_router, prefix = API_PREFIX)
    app.include_router(user_router, prefix = API_PREFIX)
    app.include_router(program_router, prefix = API_PREFIX)
    app.include_router(report_router, prefix = API_PREFIX)

    return app
