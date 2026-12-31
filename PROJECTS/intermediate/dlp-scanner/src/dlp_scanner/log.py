"""
©AngelaMos | 2026
log.py

Logging setup for structlog and the standard library

Log lines go to stderr, so that a report on stdout can be piped, and also
to a file if the config names one. Libraries can only log warnings and
errors, and without a traceback, because their debug messages and the
variables in a traceback can show the data that is being scanned.

Key exports:
  configure_logging() - sets the level, the format, and the log file

Connects to:
  scan.py - calls configure_logging() before every scan
  constants.py - LogLevel
"""

import logging
import sys

import structlog

from dlp_scanner.constants import LogLevel


SHARED_PROCESSORS: list[structlog.types.Processor] = [
    structlog.contextvars.merge_contextvars,
    structlog.stdlib.add_log_level,
    structlog.stdlib.add_logger_name,
    structlog.processors.TimeStamper(fmt = "iso"),
    structlog.stdlib.PositionalArgumentsFormatter(),
    structlog.processors.StackInfoRenderer(),
]


def configure_logging(
    level: LogLevel = "INFO",
    json_output: bool = False,
    log_file: str = "",
    colors: bool = True,
) -> None:
    """
    Set up structlog with stdlib integration

    Libraries are limited to warnings. A database driver would otherwise log
    every document it receives while this program is being debugged
    """
    structlog.configure(
        processors = [
            *SHARED_PROCESSORS,
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        logger_factory = structlog.stdlib.LoggerFactory(),
        wrapper_class = structlog.stdlib.BoundLogger,
        cache_logger_on_first_use = True,
    )

    handler: logging.Handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(_build_formatter(json_output, colors))

    root_logger = logging.getLogger()
    root_logger.handlers.clear()
    root_logger.addHandler(handler)
    root_logger.setLevel(max(logging.WARNING, logging.getLevelNamesMapping()[level]))
    logging.getLogger(__package__).setLevel(level)

    if log_file:
        file_handler = logging.FileHandler(
            log_file,
            encoding = "utf-8",
            errors = "backslashreplace",
        )
        file_handler.setFormatter(_build_formatter(json_output, colors = False))
        root_logger.addHandler(file_handler)


def _build_formatter(
    json_output: bool,
    colors: bool,
) -> structlog.stdlib.ProcessorFormatter:
    """
    Render log events as JSON lines or as readable text

    Values are written in quotes, because a file name can contain escape
    sequences for the terminal
    """
    renderer: structlog.types.Processor = (
        structlog.processors.JSONRenderer() if json_output else
        structlog.dev.ConsoleRenderer(colors = colors,
                                      repr_native_str = True)
    )
    return structlog.stdlib.ProcessorFormatter(
        foreign_pre_chain = [_drop_traceback,
                             *SHARED_PROCESSORS],
        processors = [
            structlog.stdlib.ProcessorFormatter.remove_processors_meta,
            renderer,
        ],
    )


def _drop_traceback(
    _logger: structlog.types.WrappedLogger,
    _method: str,
    event: structlog.types.EventDict,
) -> structlog.types.EventDict:
    """
    Leave the tracebacks out that libraries log

    They show the values of local variables, which is the data being scanned
    """
    event.pop("exc_info", None)
    return event
