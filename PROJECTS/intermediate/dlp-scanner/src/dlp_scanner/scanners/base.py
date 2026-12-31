"""
©AngelaMos | 2026
base.py

Protocol that describes the three scanners

FileScanner, DatabaseScanner, and NetworkScanner all have this scan()
method. None of them imports the protocol, so no type checker compares
them with it.

Connects to:
  models.py - ScanResult
"""

from typing import Protocol

from dlp_scanner.models import ScanResult


class Scanner(Protocol):
    """
    Protocol for all scan strategies
    """
    def scan(self, target: str) -> ScanResult:
        """
        Scan the target and return aggregated results
        """
        ...
