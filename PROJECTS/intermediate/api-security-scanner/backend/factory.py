"""
ⒸAngelaMos | 2026
factory.py

FastAPI application factory for main.py

create_app() creates the tables that are missing, then adds CORS, the answers
to an invalid request, to an exceeded rate limit, and to a missing database,
and the routes. The health check says whether the database is there, and is a
200 either way. There are no migrations: a table that exists stays as it is,
so an old database has to follow a changed model by hand.

Key exports:
  create_app() - builds the app and leaves no database connection open

Connects to:
  main.py - calls create_app()
  database.py - engine, Base with the tables, and database_answers()
  outage.py - the 503 for a database that is away
  rate_limit.py - the limiter, slowapi's 429 needs it on app.state
  routes/__init__.py - both routers, which bring the models in with them
"""

from fastapi import FastAPI, Request, status
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from config import settings
from core.database import Base, database_answers, engine
from core.outage import register_outage_handlers
from core.rate_limit import limiter
from routes import auth_router, scans_router


async def refuse_request(
    _request: Request,
    error: RequestValidationError,
) -> JSONResponse:
    """
    Say what is wrong with a request, but do not repeat what was in it

    That can be a password, or a text that no answer can hold
    """
    reasons = jsonable_encoder(error.errors(), exclude = {"input"})
    return JSONResponse({"detail": reasons}, status.HTTP_422_UNPROCESSABLE_CONTENT)


def create_app() -> FastAPI:
    """
    Application factory function

    gunicorn runs this before it forks its workers. Closing the pooled
    connection keeps them from talking to the database over the same socket
    """
    Base.metadata.create_all(bind = engine)
    engine.dispose()

    app = FastAPI(
        title = settings.APP_NAME,
        version = settings.VERSION,
        docs_url = "/docs",
        redoc_url = "/redoc",
        openapi_url = "/openapi.json",
        debug = settings.DEBUG,
    )

    app.state.limiter = limiter
    app.add_exception_handler(RequestValidationError, refuse_request)
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
    register_outage_handlers(app)

    app.add_middleware(
        CORSMiddleware,
        allow_origins = settings.cors_origins_list,
        allow_credentials = True,
        allow_methods = ["*"],
        allow_headers = ["*"],
    )

    _register_routes(app)

    return app


def _register_routes(app: FastAPI) -> None:
    """
    Register all application routes
    """
    @app.get("/")
    def root() -> dict[str, str]:
        """
        API root endpoint
        """
        return {
            "app": settings.APP_NAME,
            "version": settings.VERSION,
            "status": "healthy",
        }

    @app.get("/health")
    def health_check() -> dict[str, str]:
        """
        Health check endpoint, which also says whether the database is there
        """
        return {
            "status": "healthy",
            "database": "ok" if database_answers() else "unreachable",
        }

    app.include_router(auth_router)
    app.include_router(scans_router)
