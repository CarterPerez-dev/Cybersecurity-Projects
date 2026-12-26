"""
©AngelaMos | 2026
__init__.py

Flask application factory

Creates and configures the Flask app by wiring up logging, MongoDB,
Redis, CORS, rate limiting, blueprints, and CLI commands. The web
process holds no detection state: correlation and scenario playback
run in one separate engine process, started with "flask engine run",
so any number of web workers can serve requests.

Connects to:
  core/logs.py - configure_logging
  extensions.py - init_mongo, init_redis, check_connections
  core/errors.py - register_error_handlers
  core/rate_limiting.py - init_limiter
  routes/__init__.py - register_blueprints
  cli.py - register_cli
"""

from flask import Flask
from flask_cors import CORS
from werkzeug.middleware.proxy_fix import ProxyFix

from app.config import settings


def create_app() -> Flask:
    """
    Application factory that
    wires up all extensions and blueprints
    """
    from app.core.logs import configure_logging
    configure_logging()

    app = Flask(__name__)
    app.config.from_mapping(
        MONGO_URI = settings.MONGO_URI,
        MONGO_DB = settings.MONGO_DB,
        REDIS_URL = settings.REDIS_URL,
        SECRET_KEY = settings.SECRET_KEY,
        DEBUG = settings.DEBUG,
        MAX_CONTENT_LENGTH = settings.MAX_REQUEST_BYTES,
    )

    # nginx is the only hop in front of this app and replaces the header,
    # so the one address in it is the client's and rate limits are per client
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for = 1)  # type: ignore[method-assign]

    CORS(app, origins = settings.CORS_ORIGINS)

    from app.extensions import check_connections, init_mongo, init_redis
    init_mongo(app)
    init_redis(app)

    from app.core.errors import register_error_handlers
    register_error_handlers(app)

    from app.core.rate_limiting import init_limiter, limiter
    init_limiter(app)

    from app.routes import register_blueprints
    register_blueprints(app)

    from app.cli import register_cli
    register_cli(app)

    @app.get("/health")
    @limiter.exempt  # type: ignore[untyped-decorator]
    def health() -> tuple[dict[str, bool], int]:
        services = check_connections()
        return services, 200 if all(services.values()) else 503

    return app
