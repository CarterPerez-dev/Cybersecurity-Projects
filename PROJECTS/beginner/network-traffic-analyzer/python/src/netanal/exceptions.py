"""
ⒸAngelaMos | 2026
exceptions.py

Custom exception hierarchy for network traffic analyzer

All exceptions inherit from NetAnalError, which inherits from Exception.
This lets callers catch all tool errors with a single except clause while
still being able to handle specific failure modes separately.

Key exports:
  NetAnalError - Base class for all tool exceptions
  CaptureError - General capture failure
  CapturePermissionError - User lacks privileges for packet capture
  NpcapNotFoundError - Npcap not installed on Windows
  InvalidFilterError - Malformed BPF filter expression
  ExportError - Failure when writing exports or charts, or reading an export back
  AnalysisError - Failure when reading capture files
  ValidationError - Invalid input values (ports, IPs, networks, capture limits)
  describe() - Returns the reason of an exception for use in a message

Connects to:
  analyzer.py - raises AnalysisError for unreadable capture files
  capture.py - raises CaptureError and its subclasses, and InvalidFilterError
  export.py, visualization.py - raise ExportError for output files
  filters.py - raises ValidationError for invalid inputs, CaptureError without libpcap
  models.py - raises ValidationError for impossible capture limits
  main.py - turns every NetAnalError into one line and exit code 1
  __init__.py - re-exports all exceptions to the public API
"""


class NetAnalError(Exception):
    """
    Base exception for all netanal errors
    """


class CaptureError(NetAnalError):
    """
    Errors related to packet capture operations
    """


class CapturePermissionError(CaptureError):
    """
    Insufficient permissions for packet capture
    """


class NpcapNotFoundError(CaptureError):
    """
    Npcap is not installed on Windows
    """


class InvalidFilterError(NetAnalError):
    """
    Invalid BPF filter expression
    """


class ExportError(NetAnalError):
    """
    Errors when writing exports and charts or reading an export back
    """


class AnalysisError(NetAnalError):
    """
    Errors when reading capture files
    """


class ValidationError(NetAnalError):
    """
    Input validation errors
    """


def describe(error: Exception) -> str:
    """
    Get the reason of an exception without the path that OSError adds to it
    """
    return getattr(error, "strerror", None) or str(error)


__all__ = [
    "AnalysisError",
    "CaptureError",
    "CapturePermissionError",
    "ExportError",
    "InvalidFilterError",
    "NetAnalError",
    "NpcapNotFoundError",
    "ValidationError",
    "describe",
]
