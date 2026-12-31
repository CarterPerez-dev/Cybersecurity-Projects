"""
©AngelaMos | 2026
log_config.py

JSON logging to stdout for the project's own loggers

uvicorn configures only its own loggers, and Python drops INFO
records of loggers that nobody configured. configure_logging
attaches one stdout handler to each of the app, ml, and cli
loggers at the level LOG_LEVEL names, and leaves uvicorn's
loggers and the root logger alone. JsonFormatter writes one
JSON object per record. Values passed as extra = {"fields":
{...}} become keys of that object, which makes scored requests
searchable with a tool such as jq

A failure that hits every request would fill the log with
copies of one message. Code on the path of every request asks
a Throttle first, which allows each kind of message once per
LOG_REPEAT_SECONDS

Connects to:
  factory.py              - called first in create_app, with
                             settings.log_level
  cli/main                - called by the train command
  core/alerts/dispatcher  - logs threat_event fields
  core/ingestion/pipeline - Throttle for failures
  core/ingestion/tailer   - Throttle for failures
"""

import json
import logging
import math
import sys
import time
from datetime import UTC, datetime


PACKAGE_LOGGERS = ("app", "ml", "cli")
LOG_REPEAT_SECONDS = 60


class JsonFormatter(logging.Formatter):
    """
    Render a log record as one line of JSON
    """
    def format(self, record: logging.LogRecord) -> str:
        """
        Serialize the record, its fields, and its traceback if it has one
        """
        payload = {
            "time": datetime.fromtimestamp(record.created,
                                           UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            **getattr(record,
                      "fields",
                      {}),
        }
        if record.exc_info:
            payload["traceback"] = self.formatException(record.exc_info)
        return json.dumps(payload)


class Throttle:
    """
    Limits how often messages of the same kind are logged
    """
    def __init__(self) -> None:
        self._allowed_at: dict[str, float] = {}

    def allows(self, kind: str) -> bool:
        """
        Whether this kind of message was not allowed in the last minute yet
        """
        now = time.monotonic()
        if now - self._allowed_at.get(kind, -math.inf) < LOG_REPEAT_SECONDS:
            return False
        self._allowed_at[kind] = now
        return True


def configure_logging(level: str) -> None:
    """
    Send the project's own log records to stdout at the given level
    """
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    for name in PACKAGE_LOGGERS:
        logger = logging.getLogger(name)
        logger.setLevel(level.upper())
        logger.handlers = [handler]
        logger.propagate = False
