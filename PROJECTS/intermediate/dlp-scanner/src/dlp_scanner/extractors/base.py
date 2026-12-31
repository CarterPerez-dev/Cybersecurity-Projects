"""
©AngelaMos | 2026
base.py

What an extractor gets, and what it has to do

A Source is an open file with its location and its expansion limit. It can
be on disk or in memory, so the same extractor reads a file from a folder
and one from inside an archive. extract() yields text as it goes, and it
has to raise if it could not read everything, because a file that ends
without an error counts as scanned.

Key exports:
  Source - open file to read, and member() for a file inside it
  open_source() - opens a file on disk
  Extractor - protocol with extract() and supported_extensions

Connects to:
  file_scanner.py - opens files and picks the extractor for each
  members.py - wraps every member of an archive or mail in a Source
  limits.py, models.py - ExpansionLimit, Location, and TextChunk
"""

import os
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from io import BytesIO
from pathlib import Path
from typing import BinaryIO, Protocol, Self

from dlp_scanner.limits import ExpansionLimit
from dlp_scanner.models import Location, TextChunk


@dataclass(frozen = True, slots = True)
class Source:
    """
    An open file to extract text from

    A file inside an archive or a mail is read from memory and never written
    to disk, where a copy of its content could be left behind. It shares the
    expansion limit of the file it came from, so nesting does not raise it.
    Only the values of JSON and YAML files count against a limit of their own
    """
    file: BinaryIO
    location: Location
    expansion: ExpansionLimit
    depth: int = 0

    def member(self, name: str, content: bytes) -> Self:
        """
        Describe a file that was found inside this one
        """
        return replace(
            self,
            file = BytesIO(content),
            location = Location(
                source_type = "archive",
                uri = f"{self.location.uri}!{name}",
            ),
            depth = self.depth + 1,
        )


@contextmanager
def open_source(path: Path) -> Iterator[Source]:
    """
    Open a file on disk for extraction
    """
    with path.open("rb") as file:
        yield Source(
            file = file,
            location = Location(source_type = "file",
                                uri = str(path)),
            expansion = ExpansionLimit(os.fstat(file.fileno()).st_size),
        )


class Extractor(Protocol):
    """
    Protocol for text extraction from different file formats
    """
    def extract(self, source: Source) -> Iterator[TextChunk]:
        """
        Yield the text of a file and raise if any of it cannot be read
        """
        ...

    @property
    def supported_extensions(self) -> frozenset[str]:
        """
        File extensions this extractor handles
        """
        ...
