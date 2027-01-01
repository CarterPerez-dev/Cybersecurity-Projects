"""
ⒸAngelaMos | 2025
logging.py

Log format of the backend and of the libraries it runs on

Production writes JSON, every other ENVIRONMENT colored text. uvicorn
and SQLAlchemy share the handler, so their lines look the same. During a
request each line also has the correlation ID, the method and the path
that correlation.py has bound.

Key exports:
  configure_logging - sets up structlog and the standard logging module
  get_logger - logger for events of the app
  reason_of - an error in one line, for an event that needs no traceback

Connects to:
  config.py - reads ENVIRONMENT and LOG_LEVEL
  factory.py - calls configure_logging when the app starts
  security.py, health_routes.py - log what they cannot tell the client
  rate_limit.py, database.py - log that Redis or PostgreSQL is away
"""

import logging
import sys

import structlog
from structlog.types import Processor

from config import (
    settings,
    Environment,
)


def configure_logging() -> None:
    """
    Structlog with appropriate processors for the environment
    """
    shared_processors: list[Processor] = [
        structlog.contextvars.merge_contextvars,
        structlog.stdlib.add_log_level,
        structlog.stdlib.add_logger_name,
        structlog.processors.TimeStamper(fmt = "iso"),
        structlog.processors.StackInfoRenderer(),
        structlog.processors.UnicodeDecoder(),
    ]

    if settings.ENVIRONMENT == Environment.PRODUCTION:
        shared_processors.append(structlog.processors.format_exc_info)
        renderer: Processor = structlog.processors.JSONRenderer()
    else:
        renderer = structlog.dev.ConsoleRenderer(colors = True)

    structlog.configure(
        processors = shared_processors + [
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        logger_factory = structlog.stdlib.LoggerFactory(),
        wrapper_class = structlog.stdlib.BoundLogger,
        cache_logger_on_first_use = True,
    )

    formatter = structlog.stdlib.ProcessorFormatter(
        foreign_pre_chain = shared_processors,
        processors = [
            structlog.stdlib.ProcessorFormatter.remove_processors_meta,
            renderer,
        ],
    )

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(formatter)

    root_logger = logging.getLogger()
    root_logger.handlers.clear()
    root_logger.addHandler(handler)
    root_logger.setLevel(settings.LOG_LEVEL)

    for logger_name in ["uvicorn",
                        "uvicorn.access",
                        "uvicorn.error",
                        "sqlalchemy.engine"]:
        logger = logging.getLogger(logger_name)
        logger.handlers.clear()
        logger.addHandler(handler)
        logger.propagate = False

    if settings.ENVIRONMENT != Environment.DEVELOPMENT:
        logging.getLogger("sqlalchemy.engine").setLevel(logging.WARNING)


def get_logger(name: str | None = None) -> structlog.stdlib.BoundLogger:
    """
    Get a structured logger instance
    """
    return structlog.get_logger(name)


def reason_of(error: Exception) -> str:
    """
    Name an error with its class, because the message alone can be empty

    SQLAlchemy adds the statement and its values to the message of the driver, and both
    can be private. The driver's own error is in orig
    """
    cause = getattr(error, "orig", None) or error
    return f"{type(cause).__name__}: {cause}".removesuffix(": ")
