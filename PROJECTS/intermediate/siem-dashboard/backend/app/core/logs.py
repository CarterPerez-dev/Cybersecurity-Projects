"""
©AngelaMos | 2026
logs.py

Structured logging setup

Every line written through structlog is one JSON object. Tracebacks are
rendered as plain text because the renderer structlog picks by default
prints the local variables of each frame, and in a login request one of
those is the password. Gunicorn writes its own access and error lines to
the same container log, and those are not JSON.

Key exports:
  configure_logging - applies the structlog configuration

Connects to:
  config.py - reads LOG_LEVEL
  __init__.py - called first by the application factory
"""

import logging

import structlog

from app.config import settings


def configure_logging() -> None:
    """
    Route structlog through JSON lines at the configured level
    """
    level = logging.getLevelNamesMapping()[settings.LOG_LEVEL.upper()]
    structlog.configure(
        processors = [
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt = "iso"),
            structlog.processors.format_exc_info,
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class = structlog.make_filtering_bound_logger(level),
    )
