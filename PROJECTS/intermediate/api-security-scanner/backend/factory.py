"""
ⒸAngelaMos | 2026
factory.py

FastAPI application factory for main.py

create_app() creates the tables that are missing, then adds CORS, the answer
to an exceeded rate limit, and the routes. There are no migrations: a table
that exists stays as it is, so an old database has to follow a changed model
by hand. The limiter on app.state counts nothing, but slowapi's handler
fails without one.

Key exports:
  create_app() - builds the app and leaves no database connection open

Connects to:
  main.py - calls create_app()
  database.py - engine, and Base with the tables
  routes/__init__.py - both routers, which bring the models in with them
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from slowapi import (
    Limiter,
    _rate_limit_exceeded_handler,
)
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from config import settings
from core.database import Base, engine
from routes import auth_router, scans_router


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

    limiter = Limiter(key_func = get_remote_address)
    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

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
        Health check endpoint
        """
        return {"status": "healthy"}

    app.include_router(auth_router)
    app.include_router(scans_router)
