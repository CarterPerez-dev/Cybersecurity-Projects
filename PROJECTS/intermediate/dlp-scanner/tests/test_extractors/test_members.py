"""
©AngelaMos | 2026
test_members.py

Tests for files inside archives and mails

Every file in FILES is put into a ZIP, a TAR, an EML, and an MSG file, and
has to be read like a file of its own. An archive in an archive uses up the
limit of the outer one, and what is nested deeper than three levels is
reported.

Tests:
  MemberExtractor - types, broken members, and nesting
  ExpansionLimit - one limit for everything inside a file

Connects to:
  file_scanner.py - FileScanner
  documents.py - builds the members and their containers
"""

from collections.abc import Callable
from pathlib import Path

import pytest

from dlp_scanner.config import ScanConfig
from dlp_scanner.detectors.registry import DetectorRegistry
from dlp_scanner.models import ScanResult
from dlp_scanner.scanners.file_scanner import FileScanner
from tests.documents import (
    docx_file,
    mail_file,
    outlook_file,
    pdf_file,
    tar_file,
    xlsx_file,
    zip_file,
)


MB = 1024 * 1024
SSN = "456-78-9012"
TEXT = f"Employee SSN: {SSN}\n".encode()

FILES = {
    "staff.txt": TEXT,
    "staff.csv": f"name,ssn\nAnn,{SSN}\n".encode(),
    "STAFF.DOCX": docx_file("Onboarding",
                            TEXT.decode()),
    "staff.xlsx": xlsx_file([["name",
                              "ssn"],
                             ["Ann",
                              SSN]]),
    "staff.pdf": pdf_file("cover",
                          TEXT.decode()),
    "staff.zip": zip_file({"inner.txt": TEXT}),
    "staff.tar.gz": tar_file({"inner.txt": TEXT}),
    "staff.eml": mail_file(TEXT.decode()),
    "staff.msg": outlook_file(TEXT.decode()),
}
CONTAINERS: dict[str,
                 Callable[[dict[str,
                                bytes]],
                          bytes]] = {
                              "a.zip": zip_file,
                              "a.tar.gz": tar_file,
                              "a.eml": lambda files: mail_file("see attached", files),
                              "a.msg":
                              lambda files: outlook_file("see attached", files),
                          }


def _scan(path: Path, content: bytes) -> ScanResult:
    """
    Write a file and scan it with the default configuration
    """
    path.write_bytes(content)
    return FileScanner(ScanConfig(), DetectorRegistry()).scan(str(path))


def _places(result: ScanResult, path: Path) -> list[str]:
    """
    List where SSNs were found inside a file
    """
    return [
        finding.location.uri.removeprefix(str(path))
        for finding in result.findings
        if finding.rule_id == "PII_SSN"
    ]


@pytest.mark.parametrize("container", CONTAINERS)
class TestEveryKindOfMember:
    @pytest.mark.parametrize("name", FILES)
    def test_member_is_read_like_a_file_of_its_own(
        self,
        tmp_path: Path,
        container: str,
        name: str,
    ) -> None:
        path = tmp_path / container
        result = _scan(path, CONTAINERS[container]({name: FILES[name]}))
        nested = "!inner.txt" if name.endswith((".zip", ".gz")) else ""
        assert _places(result, path) == [f"!{name}{nested}"]
        assert result.errors == []
        assert result.targets_scanned == 1

    def test_unknown_type_is_read_if_it_is_text(
        self,
        tmp_path: Path,
        container: str,
    ) -> None:
        members = {
            "dump.sql": f"INSERT INTO staff (ssn) VALUES ('{SSN}');".encode(),
            "README": TEXT,
            "notes.old": TEXT.decode().encode("utf-16"),
            "photo.jpg": b"\xff\xd8\xff\xe0\x00\x10JFIF\x00" + TEXT,
        }
        path = tmp_path / container
        result = _scan(path, CONTAINERS[container](members))
        assert _places(result, path) == ["!dump.sql", "!README", "!notes.old"]
        assert result.errors == []

    def test_broken_member_is_named_and_does_not_hide_the_others(
        self,
        tmp_path: Path,
        container: str,
    ) -> None:
        members = {
            "a.txt": TEXT,
            "broken.docx": b"not a document",
            "locked.zip": b"PK\x03\x04 cut off",
            "z.txt": TEXT,
        }
        path = tmp_path / container
        result = _scan(path, CONTAINERS[container](members))
        assert _places(result, path) == ["!a.txt", "!z.txt"]
        assert len(result.errors) == 1
        assert "2 of its members not read" in result.errors[0]
        assert "broken.docx" in result.errors[0]
        assert "locked.zip" in result.errors[0]
        assert result.targets_scanned == 0


class TestNesting:
    def test_location_names_every_level(self, tmp_path: Path) -> None:
        inner = tar_file({"hr/staff.txt": b"first\n" + TEXT})
        path = tmp_path / "mail.eml"
        result = _scan(
            path,
            mail_file("hi",
                      {"backup.zip": zip_file({"b.tgz": inner})})
        )
        assert _places(result, path) == ["!backup.zip!b.tgz!hr/staff.txt"]
        assert result.findings[-1].location.line == 2

    def test_files_three_levels_deep_are_read_and_deeper_ones_reported(
        self,
        tmp_path: Path,
    ) -> None:
        content = TEXT
        for level in range(4, 0, -1):
            content = zip_file(
                {
                    f"level{level}.txt": TEXT,
                    f"level{level}.zip": content
                }
            )
        path = tmp_path / "a.zip"
        result = _scan(path, content)
        assert _places(result,
                       path) == [
                           "!level1.txt",
                           "!level1.zip!level2.txt",
                           "!level1.zip!level2.zip!level3.txt",
                       ]
        assert len(result.errors) == 1
        assert "nested deeper than 3 levels" in result.errors[0]


class TestExpansionLimitIsShared:
    @pytest.mark.parametrize("pack", [zip_file, tar_file])
    def test_inner_archives_use_up_the_limit_of_the_outer_one(
        self,
        tmp_path: Path,
        pack: Callable[[dict[str,
                             bytes]],
                       bytes],
    ) -> None:
        lines = MB // 25
        inner = pack(
            {"bomb.txt": b"SSN: 456-78-9012 and zeros\n" + b"0\n" * lines * 10}
        )
        suffix = "zip" if pack is zip_file else "tgz"
        members = {f"{number}.{suffix}": inner for number in range(40)}
        path = tmp_path / "a.zip"
        result = _scan(path, zip_file(members))
        limit = max(MB, 100 * path.stat().st_size)
        assert 0 < len(_places(result, path)) <= limit // (lines * 20)
        assert "expands past its limit" in result.errors[0]

    def test_archives_side_by_side_have_limits_of_their_own(
        self,
        tmp_path: Path,
    ) -> None:
        content = zip_file({"log.txt": b"heartbeat ok\n" * (MB // 14) + TEXT})
        for number in range(5):
            (tmp_path / f"{number}.zip").write_bytes(content)
        result = FileScanner(ScanConfig(), DetectorRegistry()).scan(str(tmp_path))
        assert len(result.findings) == 5
        assert result.errors == []
