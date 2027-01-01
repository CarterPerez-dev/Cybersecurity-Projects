"""
©AngelaMos | 2026
test_db_sqlite.py

Tests for scans of SQLite files

A scan must leave a database as it is, also in WAL mode, or when a crashed
program left a journal behind. SQLite accepts nearly any name, any text in
any column, and text that is not UTF-8, and none of that may hide a value.

Tests:
  DatabaseScanner - URIs, read-only access, names, types, and numbers

Connects to:
  db_scanner.py - DatabaseScanner
  config.py, registry.py - ScanConfig and DetectorRegistry
"""

import os
import shutil
import sqlite3
from contextlib import closing
from pathlib import Path
from urllib.parse import quote

import pytest

from dlp_scanner.config import ScanConfig
from dlp_scanner.detectors.registry import DetectorRegistry
from dlp_scanner.models import ScanResult
from dlp_scanner.scanners.db_scanner import DatabaseScanner


SSN = "456-78-9012"


@pytest.fixture
def database(tmp_path: Path) -> Path:
    """
    Provide the path of a SQLite file that does not exist yet
    """
    return tmp_path / "a.db"


def _run(database: Path, script: str) -> None:
    """
    Run a SQL script against a SQLite file
    """
    with closing(sqlite3.connect(database)) as connection:
        connection.executescript(script)


def _scan_uri(uri: str) -> ScanResult:
    """
    Scan a database with the default configuration
    """
    return DatabaseScanner(ScanConfig(), DetectorRegistry()).scan(uri)


def _scan(database: Path) -> ScanResult:
    """
    Scan a SQLite file with the default configuration
    """
    return _scan_uri(f"sqlite:///{database}")


def _rules(result: ScanResult) -> list[str]:
    """
    List the rules that reported something
    """
    return sorted(finding.rule_id for finding in result.findings)


STAFF_TABLE = f"""
    CREATE TABLE staff (ssn TEXT);
    INSERT INTO staff VALUES ('{SSN}');
"""


class TestUri:
    def test_missing_file_is_an_error_and_is_not_created(self, database: Path) -> None:
        result = _scan(database)
        assert len(result.errors) == 1
        assert str(database) in result.errors[0]
        assert not database.exists()

    @pytest.mark.parametrize(
        "name",
        [
            "my data.db",
            "100%.db",
            "a?b#c.db",
            "caf\u00e9.db",
            os.fsdecode(b"caf\xe9.db"),
        ],
    )
    def test_percent_encoded_path_is_decoded(self, tmp_path: Path, name: str) -> None:
        _run(tmp_path / name, STAFF_TABLE)
        result = _scan_uri(f"sqlite:///{quote(os.fsencode(tmp_path / name))}")
        assert result.errors == []
        assert _rules(result) == ["PII_SSN"]
        assert list(tmp_path.iterdir()) == [tmp_path / name]

    @pytest.mark.parametrize("slashes", ["", "/", "///"])
    def test_number_of_slashes_before_an_absolute_path(
        self,
        database: Path,
        slashes: str,
    ) -> None:
        _run(database, STAFF_TABLE)
        assert _rules(_scan_uri(f"sqlite://{slashes}{database}")) == ["PII_SSN"]

    def test_file_without_any_table_is_an_error(self, database: Path) -> None:
        database.touch()
        result = _scan(database)
        assert len(result.errors) == 1
        assert "No tables" in result.errors[0]

    @pytest.mark.parametrize("uri", ["sqlite://a.db", "sqlite://", "sqlite:///"])
    def test_uri_without_a_path_is_an_error(
        self,
        database: Path,
        monkeypatch: pytest.MonkeyPatch,
        uri: str,
    ) -> None:
        _run(database, STAFF_TABLE)
        monkeypatch.chdir(database.parent)
        result = _scan_uri(uri)
        assert len(result.errors) == 1
        assert "sqlite:///path/to/file.db" in result.errors[0]


class TestScanLeavesTheDatabaseAlone:
    @pytest.mark.parametrize("journal_mode", ["DELETE", "WAL"])
    def test_nothing_is_changed_or_left_behind(
        self,
        database: Path,
        journal_mode: str,
    ) -> None:
        _run(database, f"PRAGMA journal_mode = {journal_mode}; {STAFF_TABLE}")
        before = database.read_bytes()
        assert _rules(_scan(database)) == ["PII_SSN"]
        assert database.read_bytes() == before
        assert list(database.parent.iterdir()) == [database]

    @pytest.mark.skipif(os.geteuid() == 0, reason = "root may write everything")
    @pytest.mark.parametrize("journal_mode", ["DELETE", "WAL"])
    def test_folder_without_write_permission(
        self,
        database: Path,
        journal_mode: str,
    ) -> None:
        _run(database, f"PRAGMA journal_mode = {journal_mode}; {STAFF_TABLE}")
        database.parent.chmod(0o500)
        try:
            result = _scan(database)
        finally:
            database.parent.chmod(0o700)
        assert _rules(result) == ["PII_SSN"]

    def test_rows_that_are_still_in_the_write_ahead_log(
        self,
        database: Path,
        tmp_path_factory: pytest.TempPathFactory,
    ) -> None:
        link = tmp_path_factory.mktemp("links") / "current.db"
        link.symlink_to(database)
        with closing(sqlite3.connect(database)) as program:
            program.executescript(f"PRAGMA journal_mode = WAL; {STAFF_TABLE}")
            assert _rules(_scan(database)) == ["PII_SSN"]
            assert _rules(_scan(link)) == ["PII_SSN"]

    def test_journal_of_a_crashed_program(self, tmp_path: Path) -> None:
        running, crashed = tmp_path / "running.db", tmp_path / "crashed.db"
        _run(running, "CREATE TABLE staff (ssn TEXT, note TEXT);")
        with closing(sqlite3.connect(running)) as connection:
            connection.execute("PRAGMA cache_size = 1")
            rows = [("456-78-9012", "x" * 900)] * 2000
            connection.executemany("INSERT INTO staff VALUES (?, ?)", rows)
            shutil.copy(running, crashed)
            shutil.copy(f"{running}-journal", f"{crashed}-journal")

        before = crashed.read_bytes()
        result = _scan(crashed)
        assert crashed.read_bytes() == before
        assert Path(f"{crashed}-journal").exists()
        assert len(result.errors) == 1


class TestAwkwardNames:
    @pytest.mark.parametrize(
        "name",
        ['a"b',
         "a`b",
         "a]b",
         "a'b",
         "sel ect",
         'x" WHERE 0 --',
         "sqlite2024"],
    )
    def test_table_is_scanned_under_its_own_name(
        self,
        database: Path,
        name: str,
    ) -> None:
        quoted = '"' + name.replace('"', '""') + '"'
        _run(
            database,
            f"""
            CREATE TABLE {quoted} (ssn TEXT);
            INSERT INTO {quoted} VALUES ('{SSN}');
            """,
        )
        result = _scan(database)
        assert result.errors == []
        assert [f.location.table_name for f in result.findings] == [name]

    def test_column_with_a_quote_in_its_name(self, database: Path) -> None:
        _run(
            database,
            f"""
            CREATE TABLE staff ("a""b" TEXT);
            INSERT INTO staff VALUES ('{SSN}');
            """,
        )
        result = _scan(database)
        assert [f.location.column_name for f in result.findings] == ['a"b']

    def test_unreadable_table_does_not_hide_the_others(self, database: Path) -> None:
        _run(
            database,
            """
            PRAGMA writable_schema = ON;
            INSERT INTO sqlite_master VALUES (
                'table', 'aaa', 'aaa', 0,
                'CREATE VIRTUAL TABLE aaa USING missing(x)'
            );
            """,
        )
        _run(
            database,
            f"""
            CREATE TABLE staff (ssn TEXT);
            INSERT INTO staff VALUES ('{SSN}');
            """,
        )
        result = _scan(database)
        assert _rules(result) == ["PII_SSN"]
        assert "aaa" in result.errors[0]


class TestDeclaredTypes:
    @pytest.mark.parametrize(
        "declared",
        [
            "TEXT",
            "VARCHAR(11)",
            "varchar(254)",
            "CHAR(11)",
            "NVARCHAR(100)",
            "CHARACTER(80)",
            "CLOB",
            "STRING",
            "DATE",
            "",
        ],
    )
    def test_text_is_found_whatever_type_was_declared(
        self,
        database: Path,
        declared: str,
    ) -> None:
        _run(
            database,
            f"""
            CREATE TABLE staff (note {declared});
            INSERT INTO staff VALUES ('{SSN}');
            """,
        )
        result = _scan(database)
        assert _rules(result) == ["PII_SSN"]
        assert result.targets_scanned == 1

    def test_blob_columns_are_not_read(self, database: Path) -> None:
        _run(
            database,
            """
            CREATE TABLE files (content BLOB);
            INSERT INTO files VALUES (zeroblob(10));
            """,
        )
        result = _scan(database)
        assert result.targets_scanned == 0
        assert result.errors == []

    @pytest.mark.parametrize("declared", ["TEXT", ""])
    def test_text_stored_as_bytes_is_scanned(
        self,
        database: Path,
        declared: str,
    ) -> None:
        _run(
            database,
            f"""
            CREATE TABLE staff (ssn {declared});
            INSERT INTO staff VALUES (X'{SSN.encode().hex()}');
            """,
        )
        assert _rules(_scan(database)) == ["PII_SSN"]

    def test_text_that_is_not_utf8_is_still_scanned(self, database: Path) -> None:
        name = "José".encode("cp1252").hex()
        _run(
            database,
            f"""
            CREATE TABLE staff (name TEXT, ssn TEXT);
            INSERT INTO staff VALUES (CAST(X'{name}' AS TEXT), '{SSN}');
            """,
        )
        result = _scan(database)
        assert _rules(result) == ["PII_SSN"]
        assert result.errors == []


class TestNumbers:
    @pytest.mark.parametrize(
        ("column",
         "number",
         "rule_id"),
        [
            ("ssn",
             456789012,
             "PII_SSN"),
            ("card",
             4532015112830366,
             "FIN_CREDIT_CARD_VISA"),
            ("phone",
             5552345678,
             "PII_PHONE"),
        ],
    )
    def test_labeled_numbers_are_found(
        self,
        database: Path,
        column: str,
        number: int,
        rule_id: str,
    ) -> None:
        _run(
            database,
            f"""
            CREATE TABLE staff ({column} INTEGER);
            INSERT INTO staff VALUES ({number});
            """,
        )
        assert rule_id in _rules(_scan(database))

    def test_ids_and_timestamps_do_not_flood_the_report(self, database: Path) -> None:
        _run(
            database,
            """
            CREATE TABLE orders (
                id INTEGER, account INTEGER, created INTEGER,
                created_ms INTEGER, total REAL
            );
            WITH RECURSIVE numbers(i) AS (
                SELECT 0 UNION ALL SELECT i + 1 FROM numbers WHERE i < 299
            )
            INSERT INTO orders SELECT
                234567890 + i * 13, 2345678901 + i * 7919, 1766400000 + i * 37,
                1766400000000 + i * 37, i * 12.5
            FROM numbers;
            """,
        )
        result = _scan(database)
        assert result.findings == []
        assert result.targets_scanned == 1


class TestColumnNamesAreContext:
    def test_undelimited_ssn_in_a_named_column(self, database: Path) -> None:
        _run(
            database,
            """
            CREATE TABLE staff (ssn TEXT, reference TEXT);
            INSERT INTO staff VALUES ('456789012', '234567890');
            """,
        )
        result = _scan(database)
        assert [f.location.column_name for f in result.findings] == ["ssn"]
