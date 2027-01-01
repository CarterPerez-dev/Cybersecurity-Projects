"""
©AngelaMos | 2026
test_file_coverage.py

Tests for files that are hard to read, and for what a folder scan skips

The files here are in odd encodings, damaged, locked, too large, or of an
unknown type. What they hold has to be found, or an error has to say why it
was not. A folder scan also leaves files out without an error: types that are
not in include_extensions, excluded names, links to folders, and entries that
hold no data.

Tests:
  FileScanner - permissions, links, exclude patterns, and .env files
  Extractors - encodings, damage, column names, and large tables

Connects to:
  file_scanner.py, constants.py - FileScanner and SCANNABLE_EXTENSIONS
  documents.py, timing.py - zip_file() and growth()
  cli.py - app
"""

import io
import json
import os
import sqlite3
import struct
import subprocess
import sys
import wave
import zipfile
from contextlib import closing
from pathlib import Path

import docx
import fastavro
import openpyxl
import pymupdf
import pytest
from typer.testing import CliRunner

from dlp_scanner.cli import app
from dlp_scanner.config import ScanConfig
from dlp_scanner.constants import SCANNABLE_EXTENSIONS
from dlp_scanner.detectors.registry import DetectorRegistry
from dlp_scanner.models import ScanResult
from dlp_scanner.scanners.file_scanner import (
    FileScanner,
    _build_extension_map,
)
from tests.documents import zip_file
from tests.timing import LINEAR_LIMIT, SIZE_FACTOR, growth


SSN = "456-78-9012"
OTHER_SSN = "234-56-7890"
MB = 1024 * 1024

UNUSUAL_FILES: dict[
    str,
    bytes] = {
        "cp1252.csv": f"name,ssn\nJosé,{SSN}\nBob,{OTHER_SSN}\n".encode("cp1252"),
        "one-column.csv": f"ssn\n{SSN}\n{OTHER_SSN}\n".encode(),
        "one-column.tsv": f"ssn\n{SSN}\n{OTHER_SSN}\n".encode(),
        "utf16.csv": f"name,ssn\nBob,{SSN}\n".encode("utf-16"),
        "lines.json": f'{{"ssn": "{SSN}"}}\n{{"ssn": "{OTHER_SSN}"}}\n'.encode(),
        "bom.json": f'{{"ssn": "{SSN}"}}'.encode("utf-8-sig"),
        "cp1252.json": f'{{"name": "José", "ssn": "{SSN}"}}'.encode("cp1252"),
        "documents.yaml": f"ssn: '{SSN}'\n---\nssn: '{OTHER_SSN}'\n".encode(),
        "template.yaml": f"Password: !Ref DbPass\nSsn: '{SSN}'\n".encode(),
        "cp1252.yaml": f"name: José\nssn: '{SSN}'\n".encode("cp1252"),
        "unclosed.xml": f"<a><ssn>{SSN}</ssn>".encode(),
        "entities.xml": f'<!DOCTYPE a [<!ENTITY x "y">]><ssn>{SSN}</ssn>'.encode(),
        "utf16-bom.txt": f"SSN: {SSN}\r\n".encode("utf-16"),
        "utf16-le.txt": f"SSN: {SSN}\r\n".encode("utf-16-le"),
        "utf16-be.log": f"SSN: {SSN}\r\n".encode("utf-16-be"),
        "utf32.txt": f"SSN: {SSN}\r\n".encode("utf-32"),
    }
FILES_WITH_TWO_VALUES: frozenset[str] = frozenset(
    {
        "cp1252.csv",
        "one-column.csv",
        "one-column.tsv",
        "lines.json",
        "documents.yaml",
    }
)

needs_file_permissions = pytest.mark.skipif(
    os.geteuid() == 0,
    reason = "root may read everything",
)


def _scan(target: Path, config: ScanConfig | None = None) -> ScanResult:
    """
    Scan a path with the default rules
    """
    config = config or ScanConfig()
    return FileScanner(config, DetectorRegistry()).scan(str(target))


def _count(result: ScanResult, rule_id: str = "PII_SSN") -> int:
    """
    Count the findings of one rule
    """
    return sum(finding.rule_id == rule_id for finding in result.findings)


def _pdf(path: Path, pages: list[str], **options: object) -> Path:
    """
    Write a PDF with one line of text per page
    """
    document = pymupdf.open()
    for text in pages:
        document.new_page().insert_text((72, 72), text)
    document.save(str(path), **options)
    return path


def _damage_last_stream(path: Path) -> None:
    """
    Overwrite the start of the last compressed stream in a PDF
    """
    raw = path.read_bytes()
    start = raw.rindex(b"stream\n", 0, raw.rindex(b"endstream")) + len(b"stream\n")
    path.write_bytes(raw[: start + 4] + b"\xff\x00\xff\x00" + raw[start + 8 :])


def _xls(rows: list[list[str | int]]) -> bytes:
    """
    Build an Excel 2 worksheet, the oldest and simplest XLS format
    """
    def record(kind: int, data: bytes) -> bytes:
        """
        Put the type and the length of a record in front of its data
        """
        return struct.pack("<HH", kind, len(data)) + data

    sheet = record(0x09, struct.pack("<HH", 2, 0x10))
    for row, cells in enumerate(rows):
        for column, cell in enumerate(cells):
            position = struct.pack("<HH", row, column) + bytes(3)
            if isinstance(cell, int):
                sheet += record(0x03, position + struct.pack("<d", cell))
            else:
                text = cell.encode()
                sheet += record(0x04, position + bytes([len(text)]) + text)
    return sheet + record(0x0A, b"")


def _sqlite(rows: list[tuple[str, str]]) -> bytes:
    """
    Build an SQLite database file
    """
    with closing(sqlite3.connect(":memory:")) as database:
        database.execute("CREATE TABLE staff (name TEXT, ssn TEXT)")
        database.executemany("INSERT INTO staff VALUES (?, ?)", rows)
        database.commit()
        return database.serialize()


def _dbf(values: list[str]) -> bytes:
    """
    Build a dBase table with one column
    """
    width = len(values[0])
    column = struct.pack("<11sc4xB15x", b"SSN", b"C", width) + b"\r"
    table = struct.pack("<4BIHH20x", 3, 126, 12, 22, len(values), 65, width + 1)
    return table + column + "".join(f" {value}" for value in values).encode()


def _silent_wav() -> bytes:
    """
    Build a sound file of one second without a sound
    """
    file = io.BytesIO()
    with wave.open(file, "wb") as sound:
        sound.setparams((1, 2, 8000, 0, "NONE", None))
        sound.writeframes(bytes(2 * 8000))
    return file.getvalue()


class TestLibrariesDoNotPrintIntoTheReport:
    def test_json_report_of_noisy_files(self, tmp_path: Path) -> None:
        (tmp_path / "old.xls").write_bytes(_xls([["ssn", "456-78-9012"]]))
        _pdf(tmp_path / "damaged.pdf", [f"SSN: {SSN}", "second"], deflate = True)
        _damage_last_stream(tmp_path / "damaged.pdf")
        code = "from dlp_scanner.cli import app; app()"
        done = subprocess.run(
            [sys.executable,
             "-c",
             code,
             "file",
             str(tmp_path),
             "-f",
             "json"],
            capture_output = True,
            check = False,
        )
        assert len(json.loads(done.stdout)["findings"]) == 2


class TestDefaultExtensions:
    def test_every_supported_format_is_scanned_in_folders(self) -> None:
        assert _build_extension_map().keys() == SCANNABLE_EXTENSIONS


class TestUnusualTextIsStillScanned:
    @pytest.mark.parametrize("name", UNUSUAL_FILES)
    def test_values_are_found(self, tmp_path: Path, name: str) -> None:
        content = UNUSUAL_FILES[name]
        (tmp_path / name).write_bytes(content)
        result = _scan(tmp_path / name)
        assert _count(result) == (2 if name in FILES_WITH_TWO_VALUES else 1)
        assert result.errors == []
        assert result.targets_scanned == 1

    def test_binary_data_inside_a_log_does_not_hide_its_text(
        self,
        tmp_path: Path,
    ) -> None:
        path = tmp_path / "app.log"
        path.write_bytes(b"\x00\xff\x00\xfe" * 20 + f"\nSSN: {SSN}\n".encode() * 50)
        assert _count(_scan(path)) == 50

    @pytest.mark.parametrize("name", ["app.log", "app.log.1"])
    @pytest.mark.parametrize(
        ("before",
         "hole",
         "after"),
        [
            (0,
             4096,
             3),
            (0,
             100_000,
             3),
            (3,
             8192,
             0),
            (20,
             2200,
             20),
        ],
        ids = ["start",
               "long start",
               "end",
               "middle"],
    )
    def test_hole_of_nul_bytes_does_not_hide_the_text_beside_it(
        self,
        tmp_path: Path,
        name: str,
        before: int,
        hole: int,
        after: int,
    ) -> None:
        line = f"2026-12-22 INFO customer ssn={SSN} saved\n".encode()
        content = line * before + bytes(hole) + line * after
        (tmp_path / name).write_bytes(content)
        (tmp_path / "logs.zip").write_bytes(zip_file({name: content}))
        for path in (tmp_path / name, tmp_path / "logs.zip"):
            result = _scan(path)
            assert _count(result) == before + after
            assert result.errors == []
            assert result.targets_scanned == 1


class TestUnreadableFilesAreReported:
    @pytest.mark.parametrize(
        "name",
        [
            "report.docx",
            "book.xlsx",
            "book.xls",
            "scan.pdf",
            "table.parquet",
            "events.avro",
            "backup.zip",
            "backup.tar.gz",
            "mail.msg",
        ],
    )
    def test_corrupt_file(self, tmp_path: Path, name: str) -> None:
        path = tmp_path / name
        path.write_bytes(b"PK\x03\x04 not really " + SSN.encode())
        result = _scan(path)
        assert len(result.errors) == 1
        assert str(path) in result.errors[0]
        assert result.targets_scanned == 0

    def test_errors_do_not_quote_the_data_that_caused_them(
        self,
        tmp_path: Path
    ) -> None:
        workbook = openpyxl.Workbook()
        assert workbook.active is not None
        workbook.active.append([12345])
        workbook.save(tmp_path / "ok.xlsx")
        broken = tmp_path / "broken.xlsx"
        with zipfile.ZipFile(tmp_path / "ok.xlsx") as source, zipfile.ZipFile(
                broken,
                "w",
        ) as target:
            for name in source.namelist():
                content = source.read(name).replace(
                    b"<v>12345</v>",
                    f"<v>{SSN}</v>".encode()
                )
                target.writestr(name, content)

        result = _scan(broken)
        assert result.errors
        assert SSN not in "".join(result.errors)

    def test_password_protected_pdf(self, tmp_path: Path) -> None:
        path = _pdf(
            tmp_path / "locked.pdf",
            [f"SSN: {SSN}"],
            encryption = pymupdf.PDF_ENCRYPT_AES_256,
            user_pw = "user",
            owner_pw = "owner",
        )
        result = _scan(path)
        assert result.errors == [
            f"Not fully scanned: {path} (the PDF is protected with a password)"
        ]
        assert result.targets_scanned == 0

    def test_damaged_page_is_reported_and_the_others_are_scanned(
        self,
        tmp_path: Path,
    ) -> None:
        path = _pdf(tmp_path / "damaged.pdf", [f"SSN: {SSN}", "second"], deflate = True)
        _damage_last_stream(path)
        result = _scan(path)
        assert _count(result) == 1
        assert result.errors == [f"Not fully scanned: {path} (damaged page 2)"]

    def test_truncated_avro_file_is_scanned_up_to_the_damage(
        self,
        tmp_path: Path,
    ) -> None:
        schema = {
            "type": "record",
            "name": "staff",
            "fields": [{
                "name": "ssn",
                "type": "string"
            }],
        }
        path = tmp_path / "staff.avro"
        with path.open("wb") as f:
            fastavro.writer(f, schema, [{"ssn": SSN}] * 5000, sync_interval = 1000)
        path.write_bytes(path.read_bytes()[: path.stat().st_size // 2])
        result = _scan(path)
        assert 1000 < _count(result) < 5000
        assert str(path) in result.errors[0]
        assert result.targets_scanned == 0

    def test_blank_page_is_not_an_error(self, tmp_path: Path) -> None:
        path = _pdf(tmp_path / "blank.pdf", ["", f"SSN: {SSN}"])
        result = _scan(path)
        assert _count(result) == 1
        assert result.errors == []

    @needs_file_permissions
    def test_file_without_read_permission(self, tmp_path: Path) -> None:
        path = tmp_path / "secret.txt"
        path.write_text(f"SSN: {SSN}\n")
        path.chmod(0)
        result = _scan(tmp_path)
        assert str(path) in result.errors[0]
        assert result.targets_scanned == 0

    @needs_file_permissions
    def test_named_file_in_a_folder_without_permission(self, tmp_path: Path) -> None:
        folder = tmp_path / "hr"
        folder.mkdir()
        path = folder / "secret.txt"
        path.write_text(f"SSN: {SSN}\n")
        folder.chmod(0)
        try:
            result = _scan(path)
        finally:
            folder.chmod(0o700)
        assert str(path) in result.errors[0]
        assert result.targets_scanned == 0

    @needs_file_permissions
    @pytest.mark.parametrize("mode", [0o000, 0o444])
    def test_every_folder_without_permission(self, tmp_path: Path, mode: int) -> None:
        (tmp_path / "open.txt").write_text(f"SSN: {SSN}\n")
        folders = [tmp_path / "hr", tmp_path / "payroll"]
        for folder in folders:
            folder.mkdir()
            (folder / "secret.txt").write_text(f"SSN: {OTHER_SSN}\n")
            folder.chmod(mode)
        try:
            result = _scan(tmp_path)
        finally:
            for folder in folders:
                folder.chmod(0o700)
        assert _count(result) == 1
        assert len(result.errors) == 2
        for folder, error in zip(folders, sorted(result.errors), strict = True):
            assert str(folder) in error

    def test_file_over_the_size_limit(self, tmp_path: Path) -> None:
        path = tmp_path / "big.csv"
        with path.open("wb") as f:
            f.write(f"name,ssn\nBob,{SSN}\n".encode())
            f.truncate(101 * MB)
        result = _scan(tmp_path)
        assert str(path) in result.errors[0]
        assert "100 MB" in result.errors[0]
        assert result.targets_scanned == 0

    @pytest.mark.parametrize(
        ("name",
         "content"),
        [
            ("photo.jpg",
             b"\xff\xd8\xff\xe0\x00\x10JFIF\x00" + SSN.encode()),
            ("staff.db",
             _sqlite([("Ann",
                       SSN)] * 50)),
            ("staff.dbf",
             _dbf([SSN])),
            ("silence.wav",
             _silent_wav()),
        ],
    )
    def test_binary_file_of_an_unknown_type(
        self,
        tmp_path: Path,
        name: str,
        content: bytes,
    ) -> None:
        path = tmp_path / name
        path.write_bytes(content)
        result = _scan(path)
        assert result.errors == [f"Not fully scanned: {path} (unsupported file type)"]
        assert result.targets_scanned == 0


class TestFilesOfUnknownTypes:
    @pytest.mark.parametrize(
        ("name",
         "content",
         "rule_id"),
        [
            ("dump.sql",
             f"INSERT INTO staff VALUES ('{SSN}');\n".encode(),
             "PII_SSN"),
            ("export.old",
             f"SSN: {SSN}\r\n".encode("utf-16"),
             "PII_SSN"),
            ("records.dat",
             f"{'Ann Lee':\0<40}{SSN:\0<24}".encode(),
             "PII_SSN"),
            (
                "id_rsa",
                b"-----BEGIN OPENSSH PRIVATE KEY-----\nb3Bl\n",
                "CRED_PRIVATE_KEY"
            ),
            (
                "server.pem",
                b"-----BEGIN RSA PRIVATE KEY-----\nMIIE\n",
                "CRED_PRIVATE_KEY"
            ),
        ],
    )
    def test_named_file_is_read_as_text(
        self,
        tmp_path: Path,
        name: str,
        content: bytes,
        rule_id: str,
    ) -> None:
        (tmp_path / name).write_bytes(content)
        result = _scan(tmp_path / name)
        assert [finding.rule_id for finding in result.findings] == [rule_id]
        assert result.errors == []
        assert result.targets_scanned == 1

    def test_folder_scan_reads_the_ones_that_are_configured(
        self,
        tmp_path: Path,
    ) -> None:
        for name in ("dump.sql", "dump.bak"):
            (tmp_path / name).write_text(f"INSERT INTO staff VALUES ('{SSN}');\n")
        assert _scan(tmp_path).targets_scanned == 0
        config = ScanConfig()
        config.file.include_extensions.append(".sql")
        result = _scan(tmp_path, config)
        assert [f.location.uri for f in result.findings] == [str(tmp_path / "dump.sql")]
        assert result.errors == []


class TestEnvFiles:
    @pytest.mark.parametrize(
        "name",
        [".env",
         ".env.local",
         ".env.production",
         ".ENV",
         "prod.env",
         ".env.yaml"],
    )
    def test_is_scanned_by_name_and_in_a_folder(
        self,
        tmp_path: Path,
        name: str,
    ) -> None:
        (tmp_path / name).write_text("AWS_ACCESS_KEY_ID: AKIAQWERTYUIOPASDFGH\n")
        for target in (tmp_path / name, tmp_path):
            result = _scan(target)
            assert _count(result, "CRED_AWS_ACCESS_KEY") == 1
            assert result.errors == []

    def test_other_dotfiles_are_not_scanned_in_a_folder(self, tmp_path: Path) -> None:
        (tmp_path / ".envoy").write_text(f"SSN: {SSN}\n")
        assert _scan(tmp_path).targets_scanned == 0


class TestExcludePatterns:
    @pytest.mark.parametrize("pattern", ["build", "bui*", "a/build", "a/build/x.txt"])
    def test_what_matches_below_the_folder_is_left_out(
        self,
        tmp_path: Path,
        pattern: str,
    ) -> None:
        (tmp_path / "a" / "build").mkdir(parents = True)
        (tmp_path / "a" / "build" / "x.txt").write_text(f"SSN: {SSN}\n")
        (tmp_path / "a" / "x.txt").write_text(f"SSN: {OTHER_SSN}\n")
        config = ScanConfig()
        config.file.exclude_patterns = [pattern]
        result = _scan(tmp_path, config)
        assert [f.location.uri
                for f in result.findings] == [str(tmp_path / "a" / "x.txt")]

    @pytest.mark.parametrize("folder", ["node_modules", "node_modules/pkg"])
    def test_folder_that_was_asked_for_is_scanned(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        folder: str,
    ) -> None:
        target = tmp_path / folder
        target.mkdir(parents = True)
        (target / "x.txt").write_text(f"SSN: {SSN}\n")
        assert _count(_scan(target)) == 1
        monkeypatch.chdir(target)
        assert _count(_scan(Path())) == 1

    def test_file_that_was_asked_for_is_scanned(self, tmp_path: Path) -> None:
        path = tmp_path / "app.log"
        path.write_text(f"SSN: {SSN}\n")
        config = ScanConfig()
        config.file.exclude_patterns = ["*.log"]
        assert _count(_scan(tmp_path, config)) == 0
        assert _count(_scan(path, config)) == 1


class TestOneBadFileDoesNotStopTheScan:
    @pytest.fixture
    def mixed_dir(self, tmp_path: Path) -> Path:
        """
        Provide a folder with one good and one corrupt file
        """
        (tmp_path / "a.docx").write_bytes(b"not a document")
        (tmp_path / "b.txt").write_text(f"SSN: {SSN}\n")
        return tmp_path

    def test_other_files_are_scanned_and_counted(self, mixed_dir: Path) -> None:
        result = _scan(mixed_dir)
        assert _count(result) == 1
        assert result.targets_scanned == 1
        assert len(result.errors) == 1

    def test_cli_reports_the_findings_and_fails(self, mixed_dir: Path) -> None:
        result = CliRunner().invoke(app, ["file", str(mixed_dir), "-f", "json"])
        report = json.loads(result.stdout)
        assert result.exit_code == 1
        assert len(report["findings"]) == 1
        assert "a.docx" in report["scan_metadata"]["errors"][0]

    def test_excluded_folders_are_not_entered(self, tmp_path: Path) -> None:
        folder = tmp_path / "node_modules" / "pkg"
        folder.mkdir(parents = True)
        (folder / "a.docx").write_bytes(b"not a document")
        result = _scan(tmp_path)
        assert result.errors == []

    def test_entries_that_hold_no_data_are_not_errors(self, tmp_path: Path) -> None:
        (tmp_path / "gone.txt").symlink_to(tmp_path / "missing.txt")
        (tmp_path / "empty.csv").touch()
        os.mkfifo(tmp_path / "pipe.log")
        result = _scan(tmp_path)
        assert result.errors == []
        assert result.targets_scanned == 0

    @pytest.mark.parametrize("name", ["exports", "exports.csv"])
    def test_links_to_folders_are_not_followed(
        self,
        tmp_path: Path,
        tmp_path_factory: pytest.TempPathFactory,
        name: str,
    ) -> None:
        elsewhere = tmp_path_factory.mktemp("elsewhere")
        (elsewhere / "staff.txt").write_text(f"SSN: {SSN}\n")
        (tmp_path / name).symlink_to(elsewhere)
        result = _scan(tmp_path)
        assert result.findings == []
        assert result.errors == []

    def test_recursion_can_be_turned_off(self, tmp_path: Path) -> None:
        (tmp_path / "top.txt").write_text(f"SSN: {SSN}\n")
        (tmp_path / "sub").mkdir()
        (tmp_path / "sub" / "deep.txt").write_text(f"SSN: {OTHER_SSN}\n")
        config = ScanConfig()
        config.file.recursive = False
        assert _scan(tmp_path, config).targets_scanned == 1


class TestColumnNamesReachTheDetector:
    ROWS = 1200

    @pytest.fixture
    def numbers(self) -> list[str]:
        """
        Provide valid SSNs written without separators
        """
        return [f"{234567890 + i * 13}" for i in range(self.ROWS)]

    @pytest.mark.parametrize("separator", [",", ";", "\t", "|"])
    def test_every_csv_row(
        self,
        tmp_path: Path,
        numbers: list[str],
        separator: str,
    ) -> None:
        path = tmp_path / "staff.csv"
        rows = [["name", "ssn"], *(["Bob", number] for number in numbers)]
        path.write_text("".join(separator.join(row) + "\n" for row in rows))
        assert _count(_scan(path)) == self.ROWS

    def test_every_spreadsheet_row(self, tmp_path: Path, numbers: list[str]) -> None:
        workbook = openpyxl.Workbook()
        sheet = workbook.active
        assert sheet is not None
        sheet.append(["name", "ssn"])
        for number in numbers:
            sheet.append(["Bob", int(number)])
        workbook.save(tmp_path / "staff.xlsx")
        assert _count(_scan(tmp_path / "staff.xlsx")) == self.ROWS

    def test_spreadsheet_with_a_title(self, tmp_path: Path) -> None:
        workbook = openpyxl.Workbook()
        sheet = workbook.active
        assert sheet is not None
        for row in (["Employee directory"], [], ["name", "ssn"], ["Bob", 456789012]):
            sheet.append(row)
        workbook.save(tmp_path / "staff.xlsx")
        assert _count(_scan(tmp_path / "staff.xlsx")) == 1

    def test_every_legacy_spreadsheet_row(
        self,
        tmp_path: Path,
        numbers: list[str],
    ) -> None:
        rows = [["name", "ssn"], *(["Bob", int(number)] for number in numbers)]
        (tmp_path / "staff.xls").write_bytes(_xls(rows))
        assert _count(_scan(tmp_path / "staff.xls")) == self.ROWS

    def test_every_word_table_row(self, tmp_path: Path, numbers: list[str]) -> None:
        document = docx.Document()
        table = document.add_table(rows = 41, cols = 2)
        for row, values in zip(
                table.rows,
                [("name",
                  "ssn"),
                 *(("Bob",
                    number) for number in numbers[: 40])],
                strict = True,
        ):
            row.cells[0].text, row.cells[1].text = values
        document.save(str(tmp_path / "staff.docx"))
        assert _count(_scan(tmp_path / "staff.docx")) == 40

    @pytest.mark.parametrize(
        "content",
        [
            "<staff><person><ssn>456789012</ssn></person></staff>",
            '<staff><person ssn="456789012"/></staff>',
            '<h:staff xmlns:h="urn:hr"><h:ssn>456789012</h:ssn></h:staff>',
        ],
    )
    def test_xml_element_and_attribute_names(
        self,
        tmp_path: Path,
        content: str
    ) -> None:
        (tmp_path / "staff.xml").write_text(content)
        assert _count(_scan(tmp_path / "staff.xml")) == 1

    def test_first_row_of_a_file_without_headings_is_not_repeated(
        self,
        tmp_path: Path,
    ) -> None:
        path = tmp_path / "keys.csv"
        path.write_text(
            f"AKIAIOSFODNN7EXAMPLE,bob@corp.org,{SSN}\n" + "none,none,none\n" * 20
        )
        result = _scan(path)
        assert _count(result) == 1
        assert _count(result, "PII_EMAIL") == 1
        assert _count(result, "CRED_AWS_ACCESS_KEY") == 1

    def test_key_file_downloaded_from_aws(self, tmp_path: Path) -> None:
        secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        path = tmp_path / "accessKeys.csv"
        path.write_text(
            f"Access key ID,Secret access key\nAKIAIOSFODNN7EXAMPLE,{secret}\n"
        )
        result = _scan(path)
        assert _count(result, "CRED_AWS_ACCESS_KEY") == 1
        assert _count(result, "CRED_GENERIC_API_KEY") == 1

    def test_order_numbers_are_not_reported(self, tmp_path: Path) -> None:
        path = tmp_path / "orders.csv"
        rows = "".join(f"{234567890 + i * 13},{i}\n" for i in range(400))
        path.write_text("order_id,quantity\n" + rows)
        assert _scan(path).findings == []


class TestLargeTables:
    def test_scan_time_grows_with_the_number_of_rows(self, tmp_path: Path) -> None:
        for rows in (600, 600 * SIZE_FACTOR):
            (tmp_path / f"{rows}.csv").write_text(
                "id,name,email,ssn\n" + "".join(
                    f"{i},Person {i},person{i}@corp.org,456-78-{i % 9000 + 1000}\n"
                    for i in range(rows)
                )
            )
        assert growth(lambda rows: _scan(tmp_path / f"{rows}.csv"), 600) < LINEAR_LIMIT
