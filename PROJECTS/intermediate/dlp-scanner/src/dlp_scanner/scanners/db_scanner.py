"""
©AngelaMos | 2026
db_scanner.py

Scans PostgreSQL, MySQL, MongoDB, and SQLite databases

Reads a sample of every table and scans each value behind its column name.
A scan must not change anything, so tables in PostgreSQL and MySQL are
read in read-only mode, and SQLite files are opened that way. A database
that shows no tables, for example to an account without privileges, is an
error and not a clean scan. sample_percentage only applies to PostgreSQL,
and timeout_seconds only to connecting to PostgreSQL or MySQL.

Key exports:
  DatabaseScanner - scans the database that a URI names
  display_uri() - the URI without user and password, for reports and logs

Connects to:
  engine.py - creates the scanner and logs display_uri()
  registry.py, scoring.py - find the matches and build the findings
  values.py - label_values() takes arrays and documents apart
  constants.py, errors.py - skipped column types and record_error()
"""

import asyncio
import re
from collections.abc import Awaitable, Callable, Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, UTC
from functools import partial
from pathlib import Path
from typing import Any
from urllib.parse import SplitResult, unquote, urlsplit

from dlp_scanner.config import ScanConfig
from dlp_scanner.constants import (
    MIN_DB_SAMPLE_ROWS,
    SKIPPED_DB_COLUMN_TYPES_MYSQL,
    SKIPPED_DB_COLUMN_TYPES_PG,
)
from dlp_scanner.detectors.registry import DetectorRegistry
from dlp_scanner.errors import record_error
from dlp_scanner.extractors.values import label_values
from dlp_scanner.models import (
    Location,
    ScanResult,
)
from dlp_scanner.scoring import ReportPolicy, matches_to_findings


POSTGRES_SCHEMES: frozenset[str] = frozenset({
    "postgresql",
    "postgres",
})
MYSQL_SCHEMES: frozenset[str] = frozenset({
    "mysql",
    "mysql+aiomysql",
})
MONGODB_SCHEMES: frozenset[str] = frozenset({
    "mongodb",
    "mongodb+srv",
})
SQLITE_SCHEMES: frozenset[str] = frozenset({
    "sqlite",
})

ANSI_QUOTE: str = '"'
MYSQL_QUOTE: str = "`"
DEFAULT_PG_SCHEMA: str = "public"
PG_BEGIN_READ_ONLY: str = "START TRANSACTION READ ONLY"
PG_END_TRANSACTION: str = "ROLLBACK"
PG_ROW_SECURITY_QUERY: str = "SELECT row_security_active($1::text)"
ROW_SECURITY_GAP: str = "row-level security can hide rows from this account"
MYSQL_READ_ONLY: str = "SET SESSION TRANSACTION READ ONLY"
MONGODB_SYSTEM_PREFIX: str = "system."
SQLITE_JOURNAL_BYTE: int = 18
SQLITE_WAL_MODE: bytes = b"\x02"

LEADING_SLASHES = re.compile(r"^/+")
HOST_PATTERN = re.compile(r"(?:\[[^\]]+\]|[^:]*)(?::\d+)?")
BAD_URI_MESSAGE: str = (
    "Invalid database URI. Percent-encode special characters "
    "in the user name and password"
)
BAD_URI_LABEL: str = "<invalid database URI>"
NO_DATABASE_MESSAGE: str = "the URI does not name a database after the host"
NO_SQLITE_PATH_MESSAGE: str = "write the URI as sqlite:///path/to/file.db"
NO_TABLES_MESSAGE: str = (
    "No tables to scan. Check the name of the database, "
    "the privileges of the account and the table filters"
)

Row = dict[str, Any]


@dataclass(frozen = True, slots = True)
class Table:
    """
    The rows that were read from a table, and why others may be missing
    """
    rows: list[Row]
    gap: str = ""


TableReader = Callable[[], Awaitable[Table | None]]


def quote_identifier(name: str, quote: str = ANSI_QUOTE) -> str:
    """
    Quote a table or column name so that nothing in it can end the quotes
    """
    return f"{quote}{name.replace(quote, quote * 2)}{quote}"


def split_uri(uri: str) -> SplitResult:
    """
    Split a database URI, refusing one whose password would be misread

    An unescaped delimiter in a password ends the host part early. The rest
    of the password would then be taken for a host, path or query, and be
    repeated in error messages and reports
    """
    try:
        parsed = urlsplit(uri)
    except ValueError:
        raise ValueError(BAD_URI_MESSAGE) from None

    if parsed.scheme in SQLITE_SCHEMES:
        return parsed

    hosts = parsed.netloc.rpartition("@")[2].split(",")
    if "@" in f"{parsed.path}{parsed.query}{parsed.fragment}" or not all(
            HOST_PATTERN.fullmatch(host) for host in hosts):
        raise ValueError(BAD_URI_MESSAGE)
    return parsed


def display_uri(uri: str) -> str:
    """
    Reduce a database URI to what reports and logs may show
    """
    try:
        parsed = split_uri(uri)
    except ValueError:
        return BAD_URI_LABEL
    return f"{parsed.scheme}://{parsed.netloc.rpartition('@')[2]}{parsed.path}"


def database_name(uri: str) -> str:
    """
    Read the name of the database from a URI, and raise if there is none

    MySQL and MongoDB accept a connection without a database. The scan would
    then find no tables and report that everything is clean
    """
    name = unquote(split_uri(uri).path.strip("/"))
    if not name:
        raise ValueError(NO_DATABASE_MESSAGE)
    return name


def sqlite_file(uri: str) -> Path:
    """
    Find the file that a SQLite URI names, and raise if it does not exist
    """
    parsed = split_uri(uri)
    path = unquote(parsed.path, errors = "surrogateescape")
    if parsed.netloc or not path.strip("/"):
        raise ValueError(NO_SQLITE_PATH_MESSAGE)

    file = Path(LEADING_SLASHES.sub("/", path))
    if not file.is_file():
        raise FileNotFoundError(f"there is no file {file}")
    return file.resolve()


def read_only_source(file: Path) -> str:
    """
    Write the URI that lets SQLite read a file and change nothing

    A database in WAL mode has a second file beside it while it is in use, and
    SQLite would create that one for a reader too. Where it is missing, no
    program uses the database, and SQLite can be told that it does not change
    """
    with file.open("rb") as database:
        database.seek(SQLITE_JOURNAL_BYTE)
        uses_wal = database.read(1) == SQLITE_WAL_MODE
    is_unused = uses_wal and not Path(f"{file}-wal").exists()
    return f"{file.as_uri()}?mode=ro{'&immutable=1' if is_unused else ''}"


class DatabaseScanner:
    """
    Scans a sample of every database table for sensitive data
    """
    def __init__(
        self,
        config: ScanConfig,
        registry: DetectorRegistry,
    ) -> None:
        self._db_config = config.database
        self._policy = ReportPolicy.from_config(config)
        self._registry = registry

    def scan(self, target: str) -> ScanResult:
        """
        Scan a database identified by connection URI
        """
        return asyncio.run(self._scan_async(target))

    async def _scan_async(
        self,
        connection_uri: str,
    ) -> ScanResult:
        """
        Dispatch to the appropriate database scanner
        """
        result = ScanResult()

        try:
            scheme = split_uri(connection_uri).scheme
            if scheme in POSTGRES_SCHEMES:
                await self._scan_postgres(connection_uri, result)
            elif scheme in MYSQL_SCHEMES:
                await self._scan_mysql(connection_uri, result)
            elif scheme in MONGODB_SCHEMES:
                await self._scan_mongodb(connection_uri, result)
            elif scheme in SQLITE_SCHEMES:
                await self._scan_sqlite(connection_uri, result)
            else:
                record_error(result, f"Unsupported database scheme: {scheme}")
        except Exception as exc:
            record_error(result, f"Database scan failed: {_describe_error(exc)}")

        result.scan_completed_at = datetime.now(UTC)
        return result

    async def _scan_postgres(
        self,
        uri: str,
        result: ScanResult,
    ) -> None:
        """
        Scan PostgreSQL using asyncpg with TABLESAMPLE
        """
        import asyncpg

        conn = await asyncpg.connect(
            uri,
            timeout = self._db_config.timeout_seconds,
        )

        try:
            tables = [
                (
                    table if schema == DEFAULT_PG_SCHEMA else f"{schema}.{table}",
                    partial(self._read_pg_table,
                            conn,
                            schema,
                            table),
                ) for schema, table in await self._get_pg_tables(conn)
            ]
            await self._scan_tables(tables, uri, result)
        finally:
            await conn.close()

    async def _get_pg_tables(
        self,
        conn: Any,
    ) -> list[tuple[str,
                    str]]:
        """
        List the schema and name of every user table in PostgreSQL

        The information schema leaves out the tables that the account has no
        privilege for. Here they are listed, and reading them is an error
        """
        rows = await conn.fetch(
            "SELECT nspname, relname "
            "FROM pg_catalog.pg_class "
            "JOIN pg_catalog.pg_namespace ON pg_namespace.oid = relnamespace "
            "WHERE relkind IN ('r', 'p') "
            "AND nspname <> 'information_schema' "
            r"AND nspname NOT LIKE 'pg\_%'"
        )
        return [(r["nspname"], r["relname"]) for r in rows]

    async def _read_pg_table(
        self,
        conn: Any,
        schema: str,
        table_name: str,
    ) -> Table | None:
        """
        Sample a PostgreSQL table

        The read-only mode is set on the transaction and not on the session,
        where it would follow a pooled connection to its next user
        """
        source = f"{quote_identifier(schema)}.{quote_identifier(table_name)}"
        await conn.execute(PG_BEGIN_READ_ONLY)
        try:
            columns = await self._get_pg_columns(conn, source)
            if not columns:
                return None

            rows = await self._sample_pg_rows(conn, source, columns)
            policies = await conn.fetch(PG_ROW_SECURITY_QUERY, source)
        finally:
            await conn.execute(PG_END_TRANSACTION)

        gap = ROW_SECURITY_GAP if policies[0][0] is True else ""
        return Table(_name_columns(columns, rows), gap)

    async def _get_pg_columns(self, conn: Any, source: str) -> list[str]:
        """
        Find the columns of a PostgreSQL table that can hold an identifier

        The type is compared by its internal name, which is the only one that
        tells the types of extensions apart
        """
        rows = await conn.fetch(
            "SELECT attname "
            "FROM pg_catalog.pg_attribute "
            "JOIN pg_catalog.pg_type ON pg_type.oid = atttypid "
            "WHERE attrelid = $1::text::regclass "
            "AND attnum > 0 "
            "AND NOT attisdropped "
            "AND typname <> ALL($2::text[])",
            source,
            list(SKIPPED_DB_COLUMN_TYPES_PG),
        )
        return [r["attname"] for r in rows]

    async def _sample_pg_rows(
        self,
        conn: Any,
        source: str,
        columns: list[str],
    ) -> list[Any]:
        """
        Read a random sample, or everything if the sample is too small

        A sample of a small table can easily be empty. That few rows also mean
        that reading the table itself is cheap
        """
        col_list = ", ".join(quote_identifier(c) for c in columns)
        query = f"SELECT {col_list} FROM {source}"
        percentage = self._db_config.sample_percentage
        limit = self._db_config.max_rows_per_table

        rows: list[Any] = await conn.fetch(
            f"{query} TABLESAMPLE BERNOULLI({percentage}) LIMIT {limit}"
        )
        if len(rows) < min(MIN_DB_SAMPLE_ROWS, limit):
            rows = await conn.fetch(f"{query} LIMIT {limit}")
        return rows

    async def _scan_mysql(
        self,
        uri: str,
        result: ScanResult,
    ) -> None:
        """
        Scan MySQL using aiomysql with random sampling

        The read-only mode is set on the session, because a statement such as
        DROP TABLE ends a read-only transaction and then runs
        """
        import aiomysql

        parsed = split_uri(uri)
        conn = await aiomysql.connect(
            host = parsed.hostname or "localhost",
            port = parsed.port or 3306,
            user = unquote(parsed.username or "root"),
            password = unquote(parsed.password or ""),
            db = database_name(uri),
            init_command = MYSQL_READ_ONLY,
            connect_timeout = (self._db_config.timeout_seconds),
        )

        try:
            async with conn.cursor() as cur:
                await cur.execute(
                    "SELECT table_name "
                    "FROM information_schema.tables "
                    "WHERE table_schema = DATABASE() "
                    "AND table_type = 'BASE TABLE'"
                )
                names = [row[0] for row in await cur.fetchall()]
                tables = [
                    (name,
                     partial(self._read_mysql_table,
                             cur,
                             name)) for name in names
                ]
                await self._scan_tables(tables, uri, result)
        finally:
            conn.close()

    async def _read_mysql_table(
        self,
        cursor: Any,
        table_name: str,
    ) -> Table | None:
        """
        Sample a MySQL table
        """
        columns = await self._get_mysql_columns(cursor, table_name)
        if not columns:
            return None

        col_list = ", ".join(quote_identifier(c, MYSQL_QUOTE) for c in columns)
        await cursor.execute(
            f"SELECT {col_list} "
            f"FROM {quote_identifier(table_name, MYSQL_QUOTE)} "
            f"ORDER BY RAND() "
            f"LIMIT {self._db_config.max_rows_per_table}"
        )
        return Table(_name_columns(columns, await cursor.fetchall()))

    async def _get_mysql_columns(
        self,
        cursor: Any,
        table_name: str,
    ) -> list[str]:
        """
        Find the columns of a MySQL table that can hold an identifier
        """
        placeholders = ",".join(["%s"] * len(SKIPPED_DB_COLUMN_TYPES_MYSQL))
        await cursor.execute(
            "SELECT column_name "
            "FROM information_schema.columns "
            "WHERE table_name = %s "
            "AND table_schema = DATABASE() "
            f"AND data_type NOT IN ({placeholders})",
            (table_name,
             *SKIPPED_DB_COLUMN_TYPES_MYSQL),
        )
        return [row[0] for row in await cursor.fetchall()]

    async def _scan_mongodb(
        self,
        uri: str,
        result: ScanResult,
    ) -> None:
        """
        Scan MongoDB collections using pymongo async
        """
        from pymongo import AsyncMongoClient

        name = database_name(uri)
        client: AsyncMongoClient[dict[str, Any]] = AsyncMongoClient(uri)

        try:
            db = client[name]
            collections = [
                (name,
                 partial(self._read_collection,
                         db[name]))
                for name in await db.list_collection_names()
                if not name.startswith(MONGODB_SYSTEM_PREFIX)
            ]
            await self._scan_tables(collections, uri, result)
        finally:
            await client.close()

    async def _read_collection(self, collection: Any) -> Table:
        """
        Sample the documents of a MongoDB collection
        """
        sample = {"$sample": {"size": self._db_config.max_rows_per_table}}
        cursor = await collection.aggregate([sample])
        return Table(
            [
                {
                    name: value
                    for name, value in document.items()
                    if name != "_id"
                } async for document in cursor
            ]
        )

    async def _scan_sqlite(
        self,
        uri: str,
        result: ScanResult,
    ) -> None:
        """
        Scan SQLite database using aiosqlite

        The file is opened read-only. SQLite would otherwise roll back what a
        crashed program had begun to write, which changes the database
        """
        import aiosqlite

        source = read_only_source(sqlite_file(uri))
        async with aiosqlite.connect(source, uri = True) as db:
            db.text_factory = partial(str, encoding = "utf-8", errors = "replace")
            cursor = await db.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type = 'table' "
                r"AND name NOT LIKE 'sqlite\_%' ESCAPE '\'"
            )
            names = [row[0] for row in await cursor.fetchall()]
            tables = [
                (name,
                 partial(self._read_sqlite_table,
                         db,
                         name)) for name in names
            ]
            await self._scan_tables(tables, uri, result)

    async def _read_sqlite_table(
        self,
        db: Any,
        table_name: str,
    ) -> Table | None:
        """
        Sample the columns of a SQLite table that are not declared as BLOB

        SQLite treats a declared type as a hint, so any other column can
        hold text
        """
        cursor = await db.execute(
            "SELECT name FROM pragma_table_info(?) WHERE type NOT LIKE '%blob%'",
            (table_name,
             ),
        )
        columns = [row[0] for row in await cursor.fetchall()]
        if not columns:
            return None

        col_list = ", ".join(quote_identifier(c) for c in columns)
        cursor = await db.execute(
            f"SELECT {col_list} "
            f"FROM {quote_identifier(table_name)} "
            f"ORDER BY RANDOM() "
            f"LIMIT {self._db_config.max_rows_per_table}"
        )
        return Table(_name_columns(columns, await cursor.fetchall()))

    def _is_selected(self, table_name: str) -> bool:
        """
        Apply include/exclude table filters
        """
        include = self._db_config.include_tables
        if include and table_name not in include:
            return False
        return table_name not in self._db_config.exclude_tables

    async def _scan_tables(
        self,
        tables: Iterable[tuple[str,
                               TableReader]],
        uri: str,
        result: ScanResult,
    ) -> None:
        """
        Read and scan tables one by one, recording the ones that cannot be read

        A database shows no tables if its name is mistyped in a MongoDB URI, or
        if the account has no privileges in MySQL. That must not pass as clean
        """
        shown_uri = display_uri(uri)
        selected = [(name, read) for name, read in tables if self._is_selected(name)]
        if not selected:
            record_error(result, NO_TABLES_MESSAGE)

        for table_name, read_table in selected:
            try:
                table = await read_table()
            except Exception as exc:
                reason = _describe_error(exc)
                record_error(result, f"Table {table_name} not scanned: {reason}")
                continue

            if table is None:
                continue

            self._scan_rows(table.rows, table_name, shown_uri, result)
            if table.gap:
                record_error(
                    result,
                    f"Table {table_name} not fully scanned: {table.gap}",
                )
            else:
                result.targets_scanned += 1

    def _scan_rows(
        self,
        rows: Iterable[Row],
        table_name: str,
        shown_uri: str,
        result: ScanResult,
    ) -> None:
        """
        Run detection on every value with its column name in front
        """
        for row in rows:
            for column_name, value in row.items():
                location = Location(
                    source_type = "database",
                    uri = shown_uri,
                    table_name = table_name,
                    column_name = column_name,
                )
                for text in label_values(value, column_name):
                    findings = matches_to_findings(
                        self._registry.detect(text),
                        text,
                        location,
                        self._policy,
                    )
                    result.findings.extend(findings)


def _name_columns(columns: list[str], rows: Iterable[Sequence[Any]]) -> list[Row]:
    """
    Turn the rows of a query into mappings of column name to value
    """
    return [dict(zip(columns, row, strict = True)) for row in rows]


def _describe_error(exc: Exception) -> str:
    """
    Name the kind of an error that has no message, such as a timeout
    """
    return str(exc) or type(exc).__name__
