"""
©AngelaMos | 2026
limits.py

Guard against files that expand to far more than their size

A small archive or document can hold gigabytes once it is unpacked. An
ExpansionLimit adds up what comes out of one file and raises once that is
more than 100 times the size of the file, or 1 MB if that is more. What
is added with count(), such as archive members and the parts of Office
files, may not exceed 200 MB either.

Key exports:
  ExpansionLimit - check(), count_streamed(), and count()
  MAX_TOTAL_BYTES - most that count() may add up to

Connects to:
  constants.py, errors.py - the numbers, and ExtractionError
  extractors/base.py - gives every file a limit, shared by what is inside
  structured.py, protocols.py - limits of their own for JSON, YAML, and HTTP
"""

from dlp_scanner.constants import (
    MAX_ARCHIVE_TOTAL_SIZE_MB,
    MB_BYTES,
    ZIP_BOMB_RATIO_THRESHOLD,
)
from dlp_scanner.errors import ExtractionError


MAX_TOTAL_BYTES: int = MAX_ARCHIVE_TOTAL_SIZE_MB * MB_BYTES


class ExpansionLimit:
    """
    Counts what compressed data expands to and stops a decompression bomb

    All of it may only be so many times larger than the compressed data. What
    has to be in memory at the same time may not exceed a fixed size either
    """
    def __init__(self, compressed_size: int) -> None:
        in_proportion = compressed_size * ZIP_BOMB_RATIO_THRESHOLD
        self._limit = max(MB_BYTES, in_proportion)
        self._used = 0
        self._loaded = 0

    def check(self, size: int) -> None:
        """
        Raise if this much more would be too much
        """
        _compare(self._used + size, self._limit)

    def count_streamed(self, size: int) -> None:
        """
        Add what is read piece by piece and raise if it is too much
        """
        self.check(size)
        self._used += size

    def count(self, size: int) -> None:
        """
        Add what is loaded as a whole and raise if it is too much
        """
        _compare(self._loaded + size, MAX_TOTAL_BYTES)
        self.count_streamed(size)
        self._loaded += size


def _compare(size: int, limit: int) -> None:
    """
    Raise if a size is over its limit
    """
    if size > limit:
        raise ExtractionError(f"expands past its limit of {limit // MB_BYTES} MB")
