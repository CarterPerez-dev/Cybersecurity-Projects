"""
©AngelaMos | 2026
members.py
"""

from collections.abc import Callable, Iterable, Iterator

from dlp_scanner.constants import MAX_ARCHIVE_DEPTH
from dlp_scanner.errors import ExtractionError, describe_failure
from dlp_scanner.extractors.base import Extractor, Source
from dlp_scanner.extractors.plaintext import (
    PlaintextExtractor,
    looks_binary,
    read_sample,
)
from dlp_scanner.models import TextChunk


MAX_LISTED_MEMBERS: int = 5

Member = tuple[str, Callable[[], bytes]]


class MemberExtractor:
    """
    Extracts the text of files that are stored inside another file

    A member of an unknown type is read as plain text, unless it is binary.
    """
    def __init__(self, find_extractor: Callable[[str], Extractor | None]) -> None:
        self._find_extractor = find_extractor

    def extract(
        self,
        container: Source,
        members: Iterable[Member],
    ) -> Iterator[TextChunk]:
        """
        Read the members of a file and raise if any of them were not read
        """
        unread: list[str] = []

        for name, read in members:
            if container.depth >= MAX_ARCHIVE_DEPTH:
                raise ExtractionError(f"nested deeper than {MAX_ARCHIVE_DEPTH} levels")

            try:
                yield from self._extract_member(container, name, read())
            except Exception as exc:
                unread.append(f"{name} ({describe_failure(exc)})")

        if unread:
            listed = ", ".join(unread[: MAX_LISTED_MEMBERS])
            raise ExtractionError(f"{len(unread)} of its members not read: {listed}")

    def _extract_member(
        self,
        container: Source,
        name: str,
        content: bytes,
    ) -> Iterator[TextChunk]:
        """
        Pass a member to the extractor for its type
        """
        member = container.member(name, content)
        extractor = self._find_extractor(name)
        if extractor is None:
            if looks_binary(read_sample(member.file)):
                return
            extractor = PlaintextExtractor()
        yield from extractor.extract(member)
