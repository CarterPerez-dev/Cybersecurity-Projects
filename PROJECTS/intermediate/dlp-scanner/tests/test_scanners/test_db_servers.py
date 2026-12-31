"""
©AngelaMos | 2026
test_db_servers.py

Tests for scans of PostgreSQL, MySQL, and MongoDB

The drivers are replaced by stand-ins, so no test needs a server. The ones
for SQL read a statement like a server does, and _serve() notes how a scan
connected. That way quotes, read-only mode, and passwords can be checked.

Tests:
  DatabaseScanner - names, privileges, column types, samples, and filters
  display_uri() - a URI without its password

Connects to:
  db_scanner.py - DatabaseScanner and display_uri()
  fake_servers.py - the stand-ins
  cli.py - app, for reports and logs
"""

from collections.abc import Callable
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any

import aiomysql
import asyncpg
import pymongo
import pytest
from typer.testing import CliRunner

from dlp_scanner.cli import app
from dlp_scanner.config import ScanConfig
from dlp_scanner.constants import OutputFormat
from dlp_scanner.detectors.registry import DetectorRegistry
from dlp_scanner.models import ScanResult
from dlp_scanner.scanners.db_scanner import DatabaseScanner, display_uri
from tests.fake_servers import (
    FakeMongo,
    FakeMysql,
    FakePostgres,
    FakeServer,
    ServerError,
    Tables,
)


SSN = "456-78-9012"
PASSWORD = "S3cretPass"
FORMATS: list[OutputFormat] = ["json", "sarif", "csv", "console"]

POSTGRES_URI = f"postgres://scan:{PASSWORD}@db.internal:5432/shop"
MYSQL_URI = f"mysql://scan:{PASSWORD}@db.internal:3306/shop"
MONGO_URI = f"mongodb://scan:{PASSWORD}@db.internal:27017/shop"

STAFF: Tables = {("public", "staff"): {"ssn": SSN}}
HR_STAFF: Tables = {("hr", "staff"): {"note": "x", "ssn": SSN}}


@dataclass
class Traffic:
    """
    How a scan connected and which servers answered it
    """
    connections: list[dict[str, Any]] = field(default_factory = list)
    servers: list[FakeServer] = field(default_factory = list)


def _serve(
    monkeypatch: pytest.MonkeyPatch,
    tables: Tables,
    **server_options: Any,
) -> Traffic:
    """
    Answer both database drivers from the given tables

    MySQL lets a client connect without choosing a database. It sees no
    tables then
    """
    traffic = Traffic()

    def start(quote: str, options: dict[str, Any], visible: Tables) -> FakeServer:
        """
        Note the options of a connection and start a server for it
        """
        traffic.connections.append(options)
        traffic.servers.append(FakeServer(visible, quote, **server_options))
        return traffic.servers[-1]

    async def connect_postgres(dsn: str, **options: Any) -> FakePostgres:
        """
        Take the place of asyncpg.connect()
        """
        return FakePostgres(start('"', {"dsn": dsn, **options}, tables))

    async def connect_mysql(**options: Any) -> FakeMysql:
        """
        Take the place of aiomysql.connect(), and run its init_command
        """
        server = start("`", options, tables if options["db"] else {})
        if "init_command" in options:
            server.run(options["init_command"])
        return FakeMysql(server)

    monkeypatch.setattr(asyncpg, "connect", connect_postgres)
    monkeypatch.setattr(aiomysql, "connect", connect_mysql)
    return traffic


def _scan(uri: str, config: ScanConfig | None = None) -> ScanResult:
    """
    Scan a database with the default rules
    """
    return DatabaseScanner(config or ScanConfig(), DetectorRegistry()).scan(uri)


def _tables_with_ssn(result: ScanResult) -> list[str | None]:
    """
    Name the tables an SSN was found in
    """
    return [f.location.table_name for f in result.findings if f.rule_id == "PII_SSN"]


class TestNamesFromTheScannedDatabase:
    @pytest.mark.parametrize("uri", [POSTGRES_URI, MYSQL_URI])
    @pytest.mark.parametrize(
        "name",
        [
            'x",evil() --',
            "x`; DROP TABLE payroll;#",
            'a"b',
            "a`b",
            'a""b``c',
            "Order Items",
            "100%s",
            "a.b",
        ],
    )
    def test_table_and_column_names_stay_names(
        self,
        monkeypatch: pytest.MonkeyPatch,
        uri: str,
        name: str,
    ) -> None:
        _serve(monkeypatch, {("public", name): {name: SSN}})
        result = _scan(uri)
        assert result.errors == []
        assert _tables_with_ssn(result) == [name]
        assert {f.location.column_name for f in result.findings} == {name}

    @pytest.mark.parametrize("uri", [POSTGRES_URI, MYSQL_URI])
    def test_tables_are_read_in_read_only_mode(
        self,
        monkeypatch: pytest.MonkeyPatch,
        uri: str,
    ) -> None:
        traffic = _serve(monkeypatch, STAFF)
        assert _tables_with_ssn(_scan(uri)) == ["staff"]
        assert traffic.servers[0].unprotected_reads == []

    def test_mysql_session_is_read_only(self, monkeypatch: pytest.MonkeyPatch) -> None:
        traffic = _serve(monkeypatch, STAFF)
        _scan(MYSQL_URI)
        command = traffic.connections[0]["init_command"]
        assert command == "SET SESSION TRANSACTION READ ONLY"


class TestPostgresSchemas:
    def test_tables_outside_public_are_scanned_under_their_full_name(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        _serve(monkeypatch, STAFF | HR_STAFF)
        result = _scan(POSTGRES_URI)
        assert _tables_with_ssn(result) == ["staff", "hr.staff"]
        assert result.targets_scanned == 2
        assert result.errors == []

    def test_filters_use_the_full_name(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _serve(monkeypatch, STAFF | HR_STAFF)
        config = ScanConfig()
        config.database.exclude_tables = ["hr.staff"]
        assert _tables_with_ssn(_scan(POSTGRES_URI, config)) == ["staff"]
        config = ScanConfig()
        config.database.include_tables = ["hr.staff"]
        assert _tables_with_ssn(_scan(POSTGRES_URI, config)) == ["hr.staff"]


class TestUnreadableTables:
    @pytest.mark.parametrize("uri", [POSTGRES_URI, MYSQL_URI])
    def test_one_refused_table_does_not_hide_the_others(
        self,
        monkeypatch: pytest.MonkeyPatch,
        uri: str,
    ) -> None:
        payroll: Tables = {("public", "payroll"): {"ssn": SSN}}
        _serve(monkeypatch, payroll | STAFF, forbidden = {"payroll"})
        result = _scan(uri)
        assert _tables_with_ssn(result) == ["staff"]
        assert result.targets_scanned == 1
        assert result.errors == [
            "Table payroll not scanned: permission denied for table payroll"
        ]

    def test_postgres_tables_without_any_privilege_are_named(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        people: Tables = {("hr", "people"): {"ssn": SSN}}
        _serve(monkeypatch, people | STAFF, hidden = {"people"})
        result = _scan(POSTGRES_URI)
        assert _tables_with_ssn(result) == ["staff"]
        assert result.errors == [
            "Table hr.people not scanned: permission denied for table people"
        ]


class TestNoTables:
    @pytest.fixture
    def server(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """
        Answer the SQL drivers from a database whose only table is staff

        The account has no privilege for that table. MongoDB has no collections
        """
        _serve(monkeypatch, STAFF, hidden = {"staff"})
        mongo = FakeMongo({})
        monkeypatch.setattr(pymongo, "AsyncMongoClient", lambda uri: mongo)

    @pytest.mark.usefixtures("server")
    @pytest.mark.parametrize("uri", [MYSQL_URI, MONGO_URI])
    def test_database_that_shows_no_tables_is_not_called_clean(self, uri: str) -> None:
        result = _scan(uri)
        assert len(result.errors) == 1
        assert "No tables" in result.errors[0]

    @pytest.mark.usefixtures("server")
    def test_filter_that_leaves_no_table(self) -> None:
        config = ScanConfig()
        config.database.include_tables = ["staf"]
        result = _scan(POSTGRES_URI, config)
        assert len(result.errors) == 1
        assert "No tables" in result.errors[0]


class TestColumnTypes:
    def test_postgres_columns_that_can_hold_an_identifier_are_read(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        types = {
            "id": "int8",
            "ssn": "int4",
            "card": "numeric",
            "mail": "citext",
            "ids": "_text",
            "active": "bool",
            "created": "timestamptz",
            "photo": "bytea",
            "place": "geometry",
        }
        row = {
            "id": 7,
            "ssn": 456789012,
            "card": Decimal("4532015112830366"),
            "mail": "ann@corp.org",
            "ids": ["x",
                    SSN],
            "active": True,
            "created": "2026-12-23",
            "photo": b"\x00",
            "place": "0101",
        }
        traffic = _serve(monkeypatch, {("public", "staff"): row}, types = types)
        result = _scan(POSTGRES_URI)
        assert {f.location.column_name
                for f in result.findings} == {
                    "ssn",
                    "card",
                    "mail",
                    "ids",
                }
        assert result.targets_scanned == 1
        for column in ("active", "created", "photo", "place"):
            assert column not in traffic.servers[0].reads[-1]

    def test_mysql_columns_that_can_hold_an_identifier_are_read(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        row = {
            "ssn": 456789012,
            "card": Decimal("4532015112830366"),
            "score": 0.4532015112830366,
            "mail": "ann@corp.org",
            "created": "2026-12-23",
            "photo": b"\x00",
        }
        types = {
            "ssn": "int",
            "card": "decimal",
            "score": "double",
            "mail": "enum",
            "created": "datetime",
            "photo": "longblob",
        }
        traffic = _serve(monkeypatch, {("public", "staff"): row}, types = types)
        result = _scan(MYSQL_URI)
        assert {f.location.column_name
                for f in result.findings} == {
                    "ssn",
                    "card",
                    "mail",
                }
        for column in ("created", "photo"):
            assert column not in traffic.servers[0].reads[-1]

    @pytest.mark.parametrize("uri", [POSTGRES_URI, MYSQL_URI])
    def test_table_without_such_columns_is_not_counted(
        self,
        monkeypatch: pytest.MonkeyPatch,
        uri: str,
    ) -> None:
        kind = "bytea" if uri == POSTGRES_URI else "blob"
        _serve(
            monkeypatch,
            {("public",
              "files"): {
                 "content": b""
             }},
            types = {"content": kind}
        )
        result = _scan(uri)
        assert result.targets_scanned == 0
        assert result.errors == []


class TestPostgresSampling:
    def test_small_table_is_read_completely(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        for sampled in (0, 1, 99):
            traffic = _serve(monkeypatch, STAFF, sampled_rows = sampled)
            assert _tables_with_ssn(_scan(POSTGRES_URI)) == ["staff"]
            assert len(traffic.servers[0].reads) == 2
            assert "TABLESAMPLE" not in traffic.servers[0].reads[-1]
            assert "LIMIT 10000" in traffic.servers[0].reads[-1]

    @pytest.mark.parametrize(("sampled", "limit"), [(100, 10000), (20, 20)])
    def test_large_table_is_only_sampled(
        self,
        monkeypatch: pytest.MonkeyPatch,
        sampled: int,
        limit: int,
    ) -> None:
        traffic = _serve(monkeypatch, STAFF, sampled_rows = sampled)
        config = ScanConfig()
        config.database.max_rows_per_table = limit
        assert len(_tables_with_ssn(_scan(POSTGRES_URI, config))) == sampled
        assert ["TABLESAMPLE" in read for read in traffic.servers[0].reads] == [True]


class TestPostgresRowSecurity:
    def test_hidden_rows_are_reported_and_visible_ones_scanned(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        people: Tables = {("hr", "people"): {"ssn": SSN}}
        _serve(monkeypatch, people | STAFF, row_security = {"people"})
        result = _scan(POSTGRES_URI)
        assert _tables_with_ssn(result) == ["hr.people", "staff"]
        assert result.targets_scanned == 1
        assert len(result.errors) == 1
        assert "hr.people not fully scanned" in result.errors[0]
        assert "row-level security" in result.errors[0]


class TestMongo:
    @pytest.fixture
    def serve(self, monkeypatch: pytest.MonkeyPatch) -> Callable[..., FakeMongo]:
        """
        Answer the MongoDB driver from the given collections
        """
        def start(**collections: Any) -> FakeMongo:
            """
            Make the driver connect to a server with these collections
            """
            server = FakeMongo(collections)
            monkeypatch.setattr(pymongo, "AsyncMongoClient", lambda uri: server)
            return server

        return start

    def test_text_and_numbers_are_found_at_any_depth(
        self,
        serve: Callable[...,
                        FakeMongo],
    ) -> None:
        server = serve(
            users = [
                {
                    "_id": "key@corp.org",
                    "name": "Ann",
                    "ssn": 456789012,
                    "profile": {
                        "cards": [{
                            "number": 4532015112830366
                        }]
                    },
                }
            ]
        )
        result = _scan(MONGO_URI)
        assert [(f.rule_id,
                 f.location.column_name) for f in result.findings] == [
                     ("PII_SSN",
                      "ssn"),
                     ("FIN_CREDIT_CARD_VISA",
                      "profile"),
                 ]
        assert {f.location.table_name for f in result.findings} == {"users"}
        assert result.errors == []
        assert result.targets_scanned == 1
        assert server.is_closed

    def test_one_unreadable_collection_does_not_hide_the_others(
        self,
        serve: Callable[...,
                        FakeMongo],
    ) -> None:
        server = serve(audit = ServerError("not authorized"), users = [{"ssn": SSN}])
        result = _scan(MONGO_URI)
        assert _tables_with_ssn(result) == ["users"]
        assert result.errors == ["Table audit not scanned: not authorized"]
        assert result.targets_scanned == 1
        assert server.is_closed

    def test_filters_and_row_limit(self, serve: Callable[..., FakeMongo]) -> None:
        documents = [{"ssn": SSN}] * 5
        serve(users = documents, logs = documents, **{"system.views": documents})
        config = ScanConfig()
        config.database.exclude_tables = ["logs"]
        config.database.max_rows_per_table = 2
        assert _tables_with_ssn(_scan(MONGO_URI, config)) == ["users"] * 2


class TestPasswordsStayOutOfTheOutput:
    @pytest.mark.parametrize("output_format", FORMATS)
    @pytest.mark.parametrize(
        "uri",
        [
            POSTGRES_URI,
            f"postgresql://db.internal/shop?user=scan&password={PASSWORD}",
            MYSQL_URI,
        ],
    )
    def test_reports_and_logs(
        self,
        monkeypatch: pytest.MonkeyPatch,
        uri: str,
        output_format: OutputFormat,
    ) -> None:
        traffic = _serve(monkeypatch, STAFF)
        result = CliRunner().invoke(app, ["-v", "db", uri, "-f", output_format])
        assert PASSWORD in str(traffic.connections)
        assert "Social" in result.stdout
        assert PASSWORD not in result.stdout + result.stderr

    def test_location_still_names_the_server(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        _serve(monkeypatch, STAFF)
        location = _scan(POSTGRES_URI).findings[0].location
        assert location.uri == "postgres://db.internal:5432/shop"

    @pytest.mark.parametrize(
        "uri",
        [
            f"mysql://scan:{PASSWORD}#x@127.0.0.1:1/shop",
            f"mysql://scan:{PASSWORD}/x@127.0.0.1:1/shop",
            f"postgres://scan:{PASSWORD}?x@127.0.0.1:1/shop",
            f"mongodb://scan:{PASSWORD}/x@127.0.0.1:1/shop",
            f"mysql://scan:x@{PASSWORD}/x@127.0.0.1:1/shop",
            f"mysql://scan:[{PASSWORD}]x@127.0.0.1:1/shop",
            f"mysql://scan:[{PASSWORD}@127.0.0.1:1/shop",
            f"mysql://scan:{PASSWORD}/shop",
            f"postgres://h/shop?user=a@b&password={PASSWORD}",
            f"mysql:scan:{PASSWORD}@127.0.0.1/shop",
        ],
    )
    def test_uri_that_can_be_misread_is_refused_without_quoting_it(
        self,
        monkeypatch: pytest.MonkeyPatch,
        uri: str,
    ) -> None:
        traffic = _serve(monkeypatch, STAFF)
        result = CliRunner().invoke(app, ["-v", "db", uri, "-f", "json"])
        assert result.exit_code == 1
        assert traffic.connections == []
        assert "percent-encode" in result.stdout.lower()
        assert PASSWORD not in result.stdout + result.stderr

    @pytest.mark.parametrize(
        ("uri",
         "shown"),
        [
            ("postgres://u:p@h:5432/db",
             "postgres://h:5432/db"),
            ("postgres://u:p%40ss@h/db",
             "postgres://h/db"),
            ("mysql://u:p@ss@h/db",
             "mysql://h/db"),
            ("postgresql://h/db?user=u&password=p",
             "postgresql://h/db"),
            ("postgresql:///db?host=/run/postgresql",
             "postgresql:///db"),
            (
                "mongodb://u:p@h1:27017,h2:27018/db?replicaSet=r",
                "mongodb://h1:27017,h2:27018/db"
            ),
            (
                "mongodb+srv://u:p@cluster.example.net/db",
                "mongodb+srv://cluster.example.net/db"
            ),
            ("postgres://u:p@[::1]:5432/db",
             "postgres://[::1]:5432/db"),
            ("sqlite:////var/lib/a@b.db",
             "sqlite:////var/lib/a@b.db"),
        ],
    )
    def test_display_uri(self, uri: str, shown: str) -> None:
        assert display_uri(uri) == shown


class TestPercentEncodedParts:
    def test_mysql_receives_the_decoded_values(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        traffic = _serve(monkeypatch, STAFF)
        _scan("mysql://sc%40n:p%40ss%2Fw%23rd@db.internal:3306/my%20shop")
        assert traffic.connections[0]["user"] == "sc@n"
        assert traffic.connections[0]["password"] == "p@ss/w#rd"
        assert traffic.connections[0]["db"] == "my shop"

    def test_mongodb_receives_the_decoded_name(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        server = FakeMongo({"users": [{"ssn": SSN}]})
        monkeypatch.setattr(pymongo, "AsyncMongoClient", lambda uri: server)
        assert _tables_with_ssn(_scan("mongodb://h/caf%C3%A9")) == ["users"]
        assert server.database == "café"


class TestUriWithoutADatabase:
    @pytest.mark.parametrize(
        "uri",
        [
            "mysql://scan:pw@db.internal:3306/",
            "mysql://scan:pw@db.internal",
            "mongodb://db.internal:27017/",
            "mongodb://db.internal/?replicaSet=r",
        ],
    )
    def test_is_an_error_and_not_a_clean_scan(
        self,
        monkeypatch: pytest.MonkeyPatch,
        uri: str,
    ) -> None:
        _serve(monkeypatch, STAFF)
        result = _scan(uri)
        assert len(result.errors) == 1
        assert "does not name a database" in result.errors[0]
        assert result.targets_scanned == 0
