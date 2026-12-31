"""
©AngelaMos | 2026
logs.py

Structured logging setup

Every line written through structlog is one JSON object. Tracebacks are
rendered as plain text because the renderer structlog picks by default
prints the local variables of each frame, and in a login request one of
those is the password. Gunicorn writes its own access and error lines to
the same container log, and those are not JSON.

While a database is away, the same call fails again and again. An Outage
turns that into two lines, one when it begins and one when it is over,
however long it lasts and however many threads run into it.

Key exports:
  configure_logging - applies the structlog configuration
  Outage - reports when something begins to fail, and when it works again

Connects to:
  config.py - reads LOG_LEVEL
  __init__.py - calls configure_logging first
  core/rate_limiting.py - reports a limiter that counts without Redis
  core/streaming.py - reports a stream that takes no messages
  engine/correlation.py, scenarios/runner.py - report a loop that cannot work
  cli.py - reports an engine that cannot begin
"""

import logging
import threading

import structlog

from app.config import settings


logger = structlog.get_logger()


class Outage:
    """
    Something that fails for a while, reported when it begins and when it ends
    """
    def __init__(self, begin: str, end: str) -> None:
        self.is_on = False
        self._begin = begin
        self._end = end
        self._lock = threading.Lock()

    def failed(self, error: Exception) -> None:
        """
        Report the first failure and its reason
        """
        with self._lock:
            if not self.is_on:
                self.is_on = True
                logger.warning(self._begin, error = str(error))

    def worked(self) -> None:
        """
        Report the first success after a failure
        """
        if not self.is_on:
            return
        with self._lock:
            if self.is_on:
                self.is_on = False
                logger.info(self._end)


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
