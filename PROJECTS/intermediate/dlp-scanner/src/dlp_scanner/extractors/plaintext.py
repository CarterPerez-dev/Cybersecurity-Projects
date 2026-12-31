"""
©AngelaMos | 2026
plaintext.py

Reads text files, and tells text from binary data

A file is read in chunks of 500 lines, or fewer once they add up to a
million characters. The encoding is guessed from its first bytes, because
no pattern matches in UTF-16 that is read as UTF-8. A log that was cut
while a program had it open can start with a long hole of NUL bytes.
read_sample() skips it, since it says nothing about the text behind it.

Key exports:
  PlaintextExtractor - extractor for text and source code
  batch_lines() - groups lines into chunks
  detect_encoding(), guess_encoding() - encoding of a file or of some bytes
  looks_binary() - tells if the first bytes of a file are binary data

Connects to:
  tables.py, values.py - use batch_lines()
  structured.py, email.py - use the encoding, or fall back to plain text
  file_scanner.py, members.py - read files of an unknown type with it
"""

import codecs
import re
from collections.abc import Iterable, Iterator
from dataclasses import replace
from functools import partial
from io import TextIOWrapper
from typing import BinaryIO

from dlp_scanner.extractors.base import Source
from dlp_scanner.models import TextChunk


PLAINTEXT_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".txt",
        ".log",
        ".cfg",
        ".ini",
        ".conf",
        ".toml",
        ".md",
        ".rst",
        ".html",
        ".htm",
        ".tsv",
        ".env",
        ".sh",
        ".bat",
        ".ps1",
        ".py",
        ".js",
        ".ts",
        ".go",
        ".rb",
        ".java",
        ".c",
        ".cpp",
        ".h",
        ".hpp",
        ".rs",
        ".tf",
        ".hcl",
    }
)

CHUNK_MAX_LINES: int = 500
CHUNK_MAX_CHARS: int = 1_000_000
ENCODING_SAMPLE_BYTES: int = 4096
WIDEST_CHARACTER_BYTES: int = 4
DEFAULT_ENCODING: str = "utf-8"
UNMARKED_ENCODINGS: list[str] = ["utf-32-le", "utf-32-be", "utf-16-le", "utf-16-be"]
BINARY_CHARACTER = re.compile(r"[\x01-\x06\x0e-\x1a\x1c-\x1f]")

BOM_ENCODINGS: list[tuple[bytes,
                          str]] = [
                              (codecs.BOM_UTF32_LE,
                               "utf-32"),
                              (codecs.BOM_UTF32_BE,
                               "utf-32"),
                              (codecs.BOM_UTF16_LE,
                               "utf-16"),
                              (codecs.BOM_UTF16_BE,
                               "utf-16"),
                              (codecs.BOM_UTF8,
                               "utf-8-sig"),
                          ]


def read_sample(file: BinaryIO) -> bytes:
    """
    Read the first bytes that tell something about a file, and rewind it

    A log that is cut while a program has it open begins with a hole of NUL
    bytes, which can be far longer than a sample. The sample starts behind it,
    at a place where a character of any width can start
    """
    start = 0
    for block in iter(partial(file.read, ENCODING_SAMPLE_BYTES), b""):
        text = block.lstrip(b"\0")
        start += len(block) - len(text)
        if text:
            break

    file.seek(start - start % WIDEST_CHARACTER_BYTES)
    sample = file.read(ENCODING_SAMPLE_BYTES)
    file.seek(0)
    return sample


def detect_encoding(file: BinaryIO) -> str:
    """
    Detect the encoding of a text file from its first bytes
    """
    return guess_encoding(read_sample(file))


def guess_encoding(data: bytes) -> str:
    """
    Tell UTF-16 and UTF-32 text from UTF-8 by its byte-order mark or letters

    Without a mark, most characters of the text have to be Latin ones. NUL
    characters do not count, because there can be a hole of them in any text.
    A letter at the edge of a hole looks like UTF-16, so one is not enough
    """
    sample = data[: ENCODING_SAMPLE_BYTES]

    for mark, encoding in BOM_ENCODINGS:
        if sample.startswith(mark):
            return encoding

    for encoding in UNMARKED_ENCODINGS:
        text = sample.decode(encoding, errors = "replace").replace("\0", "")
        latin = text.encode("latin-1", errors = "ignore")
        if len(latin) > max(1, len(text) // 2):
            return encoding

    return DEFAULT_ENCODING


def looks_binary(sample: bytes) -> bool:
    """
    Check for NUL bytes along with other characters that no text contains

    NUL bytes alone prove nothing. They can be a hole, or half of UTF-16
    """
    text = sample.decode(guess_encoding(sample), errors = "replace")
    return b"\0" in sample and BINARY_CHARACTER.search(text) is not None


def batch_lines(lines: Iterable[str]) -> Iterator[list[str]]:
    """
    Group lines into batches that are small enough to scan each at once

    If the next line cannot be read, the ones before it are passed on first
    """
    batch: list[str] = []
    size = 0

    try:
        for line in lines:
            batch.append(line)
            size += len(line)
            if len(batch) == CHUNK_MAX_LINES or size >= CHUNK_MAX_CHARS:
                yield batch
                batch, size = [], 0
    except Exception:
        if batch:
            yield batch
        raise

    if batch:
        yield batch


class PlaintextExtractor:
    """
    Extracts text from plaintext and source code files
    """
    @property
    def supported_extensions(self) -> frozenset[str]:
        """
        File extensions this extractor handles
        """
        return PLAINTEXT_EXTENSIONS

    def extract(self, source: Source) -> Iterator[TextChunk]:
        """
        Read a text file in chunks that know the line they start at
        """
        text = TextIOWrapper(
            source.file,
            encoding = detect_encoding(source.file),
            errors = "replace",
        )
        first_line = 1

        for lines in batch_lines(text):
            yield TextChunk(
                text = "".join(lines),
                location = replace(source.location,
                                   line = first_line,
                                   column = 1),
            )
            first_line += len(lines)
