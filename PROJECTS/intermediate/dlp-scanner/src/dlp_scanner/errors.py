"""
©AngelaMos | 2026
errors.py
"""

import structlog

from dlp_scanner.models import ScanResult


log = structlog.get_logger()


class ExtractionError(Exception):
    """
    Raised when a file, or part of it, could not be read as text
    """


def describe_failure(exc: Exception) -> str:
    """
    Describe a failure without quoting scanned data

    Parsers put the value they choked on into their messages, so only the
    messages of this project and of the operating system are repeated.
    """
    if isinstance(exc, ExtractionError | OSError):
        return str(exc)
    return type(exc).__name__


def record_error(result: ScanResult, message: str) -> None:
    """
    Report something that was not, or not completely, scanned

    The log line is what tells the user about it when the report itself goes
    to a file or to another program.
    """
    log.warning("not_scanned", reason = message)
    result.errors.append(message)
