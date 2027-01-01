"""
©AngelaMos | 2026
errors.py

Failures of a scan, and how they are reported

A file, table, or flow that cannot be read does not stop a scan, but it
has to show up in the result. The scanners pass the reason to
record_error(). For files and captures it comes from describe_failure(),
which leaves out the messages of parsers, because those like to quote the
value they failed on. Encrypted streams, unknown binary files in archives,
and damaged frames beside good ones are skipped without an error.

Key exports:
  ExtractionError - a file, or a part of it, could not be read
  describe_failure() - reason for a failure without scanned data
  record_error() - logs a reason and adds it to the result

Connects to:
  models.py - ScanResult.errors
  extractors/, limits.py, pcap.py - raise ExtractionError
  file_scanner.py, db_scanner.py, network_scanner.py - call record_error()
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
    messages of this project and of the operating system are repeated
    """
    if isinstance(exc, ExtractionError | OSError):
        return str(exc)
    return type(exc).__name__


def record_error(result: ScanResult, message: str) -> None:
    """
    Report something that was not, or not completely, scanned

    The log line is what tells the user about it when the report itself goes
    to a file or to another program
    """
    log.warning("not_scanned", reason = message)
    result.errors.append(message)
