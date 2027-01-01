"""
©AngelaMos | 2026
test_archive.py

Tests for scanning inside ZIP and TAR archives

Most of them write an archive to disk and scan it. A bomb is a small
archive that expands to many times its size, and reading it has to stop at
the limit. Other types of members are tested in test_members.py.

Tests:
  ArchiveExtractor - file names, encodings, and members that are skipped
  ExpansionLimit - bombs of text, of empty members, and of one header

Connects to:
  file_scanner.py - FileScanner, and _build_extension_map() for the bombs
  archive.py - MAX_MEMBER_BYTES, which two tests lower
  base.py, errors.py - open_source() and ExtractionError
"""

import gzip
import io
import random
import tarfile
import tracemalloc
import zipfile
from pathlib import Path

import pytest

from dlp_scanner.config import ScanConfig
from dlp_scanner.detectors.registry import DetectorRegistry
from dlp_scanner.errors import ExtractionError
from dlp_scanner.extractors import archive as archive_module
from dlp_scanner.extractors.base import open_source
from dlp_scanner.models import ScanResult
from dlp_scanner.scanners.file_scanner import FileScanner, _build_extension_map


MB = 1024 * 1024
DOCUMENT = b"Employee SSN: 456-78-9012\n"


def _write_zip(path: Path, members: dict[str, bytes]) -> Path:
    """
    Write a compressed ZIP archive
    """
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in members.items():
            archive.writestr(name, content)
    return path


def _write_tar(path: Path, members: dict[str, bytes], mode: str = "w:gz") -> Path:
    """
    Write a TAR archive
    """
    with tarfile.open(path, mode) as archive:
        for name, content in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
    return path


def _write_archive(path: Path, members: dict[str, bytes]) -> Path:
    """
    Write the kind of archive a file name asks for
    """
    lowered = path.name.lower()
    if lowered.endswith(".zip"):
        return _write_zip(path, members)
    if lowered.endswith(".tar.bz2"):
        return _write_tar(path, members, "w:bz2")
    return _write_tar(path, members, "w" if lowered.endswith(".tar") else "w:gz")


def _scan(target: Path) -> ScanResult:
    """
    Scan a path with the default configuration
    """
    return FileScanner(ScanConfig(), DetectorRegistry()).scan(str(target))


def _read_until_error(path: Path) -> tuple[int, str]:
    """
    Extract an archive and return the number of characters and the final error
    """
    size = 0
    try:
        with open_source(path) as source:
            for chunk in _build_extension_map()[".zip"].extract(source):
                size += len(chunk.text)
    except ExtractionError as exc:
        return size, str(exc)
    return size, ""


ARCHIVE_NAMES = [
    "export.zip",
    "export.tar",
    "export.tar.gz",
    "export.tgz",
    "export.tar.bz2",
    "EXPORT.ZIP",
    "EXPORT.TAR.GZ",
    "Export.Tgz",
    "EXPORT.TAR.BZ2",
]


class TestArchivesAreScanned:
    @pytest.mark.parametrize("name", ARCHIVE_NAMES)
    def test_in_a_folder_scan(self, tmp_path: Path, name: str) -> None:
        _write_archive(tmp_path / name, {"staff.txt": DOCUMENT})
        result = _scan(tmp_path)
        assert [f.rule_id for f in result.findings] == ["PII_SSN"]
        assert result.targets_scanned == 1

    @pytest.mark.parametrize("name", ARCHIVE_NAMES)
    def test_when_named_directly(self, tmp_path: Path, name: str) -> None:
        path = _write_archive(tmp_path / name, {"staff.txt": DOCUMENT})
        assert [f.rule_id for f in _scan(path).findings] == ["PII_SSN"]

    def test_location_names_the_member(self, tmp_path: Path) -> None:
        path = _write_zip(tmp_path / "a.zip", {"hr/staff.txt": DOCUMENT})
        assert _scan(path).findings[0].location.uri == f"{path}!hr/staff.txt"

    @pytest.mark.parametrize("name", ["report..final.txt", "/srv/data/staff.txt"])
    @pytest.mark.parametrize("archive", ["a.zip", "a.tar.gz"])
    def test_member_names_are_only_labels(
        self,
        tmp_path: Path,
        archive: str,
        name: str,
    ) -> None:
        path = _write_archive(tmp_path / archive, {name: DOCUMENT})
        assert [f.rule_id for f in _scan(path).findings] == ["PII_SSN"]

    @pytest.mark.parametrize("archive", ["a.zip", "a.tar.gz"])
    @pytest.mark.parametrize("encoding", ["utf-16", "utf-16-le", "utf-16-be", "utf-32"])
    def test_member_encoding_is_detected(
        self,
        tmp_path: Path,
        archive: str,
        encoding: str,
    ) -> None:
        content = DOCUMENT.decode().encode(encoding)
        path = _write_archive(tmp_path / archive, {"staff.txt": content})
        assert [f.rule_id for f in _scan(path).findings] == ["PII_SSN"]


class TestSkippedMembersAreReported:
    def test_encrypted_member_does_not_hide_the_others(self, tmp_path: Path) -> None:
        path = tmp_path / "a.zip"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("locked.txt", b"x" * 20)
            archive.writestr("open.txt", DOCUMENT)
        raw = bytearray(path.read_bytes())
        raw[raw.index(b"PK\x03\x04") + 6] |= 1
        raw[raw.index(b"PK\x01\x02") + 8] |= 1
        path.write_bytes(bytes(raw))

        result = _scan(path)
        assert [f.rule_id for f in result.findings] == ["PII_SSN"]
        assert "locked.txt" in result.errors[0]
        assert result.targets_scanned == 0

    @pytest.mark.parametrize("name", ["a.zip", "a.tar.gz"])
    def test_member_over_the_size_limit(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        name: str,
    ) -> None:
        monkeypatch.setattr(archive_module, "MAX_MEMBER_BYTES", 1000)
        path = _write_archive(
            tmp_path / name,
            {
                "small.txt": DOCUMENT,
                "huge.txt": DOCUMENT * 100
            },
        )
        result = _scan(path)
        assert [f.rule_id for f in result.findings] == ["PII_SSN"]
        assert "huge.txt" in result.errors[0]
        assert "small.txt" not in result.errors[0]

    def test_oversized_zip_member_does_not_use_up_the_expansion_limit(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(archive_module, "MAX_MEMBER_BYTES", MB)
        path = _write_zip(
            tmp_path / "a.zip",
            {
                "disk.img": bytes(3 * MB),
                "staff.txt": DOCUMENT
            },
        )
        result = _scan(path)
        assert [f.rule_id for f in result.findings] == ["PII_SSN"]
        assert "disk.img" in result.errors[0]

    def test_truncated_archive_keeps_what_was_read(self, tmp_path: Path) -> None:
        path = _write_tar(
            tmp_path / "a.tar.gz",
            {
                "staff.txt": DOCUMENT,
                "noise.txt": random.Random(1).randbytes(MB)
            },
        )
        path.write_bytes(path.read_bytes()[: MB // 2])
        result = _scan(path)
        assert "PII_SSN" in {f.rule_id for f in result.findings}
        assert result.errors


class TestExpansionLimit:
    @pytest.mark.parametrize("name", ["bomb.zip", "bomb.tar.gz", "bomb.tar.bz2"])
    def test_small_archive_cannot_expand_without_end(
        self,
        tmp_path: Path,
        name: str,
    ) -> None:
        members = {f"{i}.txt": b"x\n" * MB for i in range(6)}
        path = _write_archive(tmp_path / name, members)
        limit = max(MB, 100 * path.stat().st_size)
        assert limit < 4 * MB
        size, error = _read_until_error(path)
        assert size <= limit
        assert "expands" in error

    def test_many_empty_tar_members_count_towards_the_limit(
        self,
        tmp_path: Path,
    ) -> None:
        members = {f"{i}.txt": b"" for i in range(20000)}
        path = _write_tar(tmp_path / "bomb.tar.bz2", members, "w:bz2")
        _, error = _read_until_error(path)
        assert "expands" in error

    def test_oversized_tar_header_is_not_loaded(self, tmp_path: Path) -> None:
        header = tarfile.TarInfo("././@PaxHeader")
        header.type = tarfile.XHDTYPE
        header.size = 40 * MB
        path = tmp_path / "bomb.tar.gz"
        with gzip.open(path, "wb") as f:
            f.write(header.tobuf())
            for _ in range(40):
                f.write(b"\0" * MB)

        tracemalloc.start()
        _, error = _read_until_error(path)
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        assert "expands" in error
        assert peak < 20 * MB

    def test_repetitive_log_is_not_a_bomb(self, tmp_path: Path) -> None:
        log = b"2026-12-22 INFO heartbeat ok\n" * 20000 + DOCUMENT
        path = _write_zip(tmp_path / "logs.zip", {"app.log": log})
        assert len(log) > 100 * path.stat().st_size
        result = _scan(path)
        assert [f.rule_id for f in result.findings] == ["PII_SSN"]
        assert result.errors == []
