"""
©AngelaMos | 2026
archive.py

Reads the files inside ZIP and TAR archives

Lists the members of an archive with a way to read each of them, and
leaves the reading to MemberExtractor. Whether a TAR file is compressed
is told by its first bytes and not by its name. Everything that is
unpacked counts towards the ExpansionLimit of the archive. An encrypted
member, or one over 50 MB, is reported as not read.

Key exports:
  ArchiveExtractor - extractor for .zip, .tar, .tar.gz, .tgz, and .tar.bz2
  CappedReader - counts the bytes of a TAR file as they are unpacked

Connects to:
  file_scanner.py - creates the extractor
  members.py - MemberExtractor reads what is listed here
  limits.py - stops an archive that expands too far
"""

import bz2
import gzip
import tarfile
import zipfile
from collections.abc import Iterator
from functools import partial
from typing import IO, BinaryIO, cast

from dlp_scanner.constants import (
    ARCHIVE_EXTENSIONS,
    MAX_ARCHIVE_MEMBER_SIZE_MB,
    MB_BYTES,
)
from dlp_scanner.errors import ExtractionError
from dlp_scanner.extractors.base import Source
from dlp_scanner.extractors.members import Member, MemberExtractor
from dlp_scanner.limits import ExpansionLimit
from dlp_scanner.models import TextChunk


MAX_MEMBER_BYTES: int = MAX_ARCHIVE_MEMBER_SIZE_MB * MB_BYTES

GZIP_MAGIC: bytes = b"\x1f\x8b"
BZIP2_MAGIC: bytes = b"BZh"
ZIP_ENCRYPTED_FLAG: int = 0x1


class ArchiveExtractor:
    """
    Extracts text content from archive files with security guards
    """
    def __init__(self, members: MemberExtractor) -> None:
        self._members = members

    @property
    def supported_extensions(self) -> frozenset[str]:
        """
        File extensions this extractor handles
        """
        return ARCHIVE_EXTENSIONS

    def extract(self, source: Source) -> Iterator[TextChunk]:
        """
        Extract text from archive members and raise if any could not be read
        """
        is_zip = source.location.uri.lower().endswith(".zip")
        list_members = _zip_members if is_zip else _tar_members
        yield from self._members.extract(source, list_members(source))


class CappedReader:
    """
    Reads a decompressed archive until it has expanded past its limit
    """
    def __init__(self, stream: BinaryIO, expansion: ExpansionLimit) -> None:
        self._stream = stream
        self._expansion = expansion

    def read(self, size: int) -> bytes:
        """
        Read the next bytes and count them towards the limit
        """
        data = self._stream.read(size)
        self._expansion.count(len(data))
        return data


def _zip_members(source: Source) -> Iterator[Member]:
    """
    List the files in a ZIP archive with a way to read them

    A member that is too large to be read is never decompressed, so it does
    not count towards the limit
    """
    with zipfile.ZipFile(source.file) as archive:
        for info in archive.infolist():
            if info.file_size <= MAX_MEMBER_BYTES:
                source.expansion.count(info.file_size)
            if not info.is_dir():
                yield info.filename, partial(_read_zip, archive, info)


def _read_zip(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> bytes:
    """
    Read one ZIP member
    """
    if info.flag_bits & ZIP_ENCRYPTED_FLAG:
        raise ExtractionError("encrypted")
    _check_size(info.file_size)
    return archive.read(info)


def _tar_members(source: Source) -> Iterator[Member]:
    """
    List the files in a TAR archive with a way to read them
    """
    with _open_tar(source.file) as stream:
        reader = cast(IO[bytes], CappedReader(stream, source.expansion))
        with tarfile.open(fileobj = reader, mode = "r|") as archive:
            for info in archive:
                if info.isfile():
                    yield info.name, partial(_read_tar, archive, info)


def _read_tar(archive: tarfile.TarFile, info: tarfile.TarInfo) -> bytes:
    """
    Read one TAR member
    """
    _check_size(info.size)
    content = archive.extractfile(info)
    return content.read() if content is not None else b""


def _open_tar(file: BinaryIO) -> BinaryIO:
    """
    Decompress a TAR file if its first bytes ask for that
    """
    magic = file.read(len(BZIP2_MAGIC))
    file.seek(0)

    if magic.startswith(GZIP_MAGIC):
        return cast(BinaryIO, gzip.open(file))
    if magic.startswith(BZIP2_MAGIC):
        return cast(BinaryIO, bz2.open(file))
    return file


def _check_size(size: int) -> None:
    """
    Refuse to load a member that is too large
    """
    if size > MAX_MEMBER_BYTES:
        raise ExtractionError(f"over {MAX_ARCHIVE_MEMBER_SIZE_MB} MB")
