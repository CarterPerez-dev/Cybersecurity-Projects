"""
©AngelaMos | 2026
base.py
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
