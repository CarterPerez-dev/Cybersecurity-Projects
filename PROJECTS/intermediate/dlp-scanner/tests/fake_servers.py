"""
©AngelaMos | 2026
fake_servers.py
"""

import re
from collections.abc import AsyncIterator, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Self


SELECT = re.compile(r"SELECT (?P<columns>.+?) FROM (?P<rest>.+)", re.DOTALL)
ALLOWED_TAIL = re.compile(
    r"\s*(TABLESAMPLE BERNOULLI\(\d+\))?\s*(ORDER BY RAND\(\))?\s*(LIMIT \d+)?\s*"
)
READ_ONLY_FROM_HERE = {
    "START TRANSACTION READ ONLY": True,
    "SET SESSION TRANSACTION READ ONLY": True,
    "ROLLBACK": False,
}

Tables = dict[tuple[str, str], dict[str, Any]]


class ServerError(Exception):
    """
    Raised for a statement a real server would refuse or misunderstand
    """


class Record:
    """
    Stands in for a driver row that is readable by name and by position
    """
    def __init__(self, values: dict[str, Any]) -> None:
        self._values = values

    def __getitem__(self, key: str | int) -> Any:
        if isinstance(key, str):
            return self._values[key]
        return list(self._values.values())[key]

    def __iter__(self) -> Iterator[Any]:
        return iter(self._values.values())

    def __len__(self) -> int:
        return len(self._values)

    def get(self, key: str) -> Any:
        return self._values[key]


@dataclass
class FakeServer:
    """
    Holds tables with one row each and answers the statements a scan sends

    Quoted identifiers are read like a server reads them, so a name that ends
    its own quotes leaves text behind and raises. A sample is random, and one
    of a single row is nearly always empty.

    The account may not read a forbidden table. If it has no privilege for a
    table at all, the table is hidden, and the information schema leaves it out.
    """
    tables: Tables
    quote: str
    forbidden: set[str] = field(default_factory = set)
    hidden: set[str] = field(default_factory = set)
    row_security: set[str] = field(default_factory = set)
    types: Mapping[str, str] = field(default_factory = dict)
    sampled_rows: int = 0
    unprotected_reads: list[str] = field(default_factory = list)
    reads: list[str] = field(default_factory = list)
    _read_only: bool = False

    def run(self, statement: str, arguments: Sequence[Any] = ()) -> list[Record]:
        """
        Execute one statement
        """
        if statement in READ_ONLY_FROM_HERE:
            self._read_only = READ_ONLY_FROM_HERE[statement]
            return []
        if "information_schema.tables" in statement:
            assert "table_type = 'BASE TABLE'" in statement
            visible = [name for _, name in self.tables if name not in self.hidden]
            return [Record({"TABLE_NAME": name}) for name in visible]
        if "information_schema.columns" in statement:
            assert "data_type NOT IN" in statement
            return self._list_columns("COLUMN_NAME", arguments[: 1], arguments[1 :])
        if "pg_catalog.pg_class" in statement:
            assert "relkind IN ('r', 'p')" in statement
            assert "'public'" not in statement
            return [
                Record({
                    "nspname": key[0],
                    "relname": key[1]
                }) for key in self.tables
            ]
        if "pg_catalog.pg_attribute" in statement:
            assert "typname <> ALL" in statement
            path, _ = self._identifiers(arguments[0], ".")
            return self._list_columns("attname", path, arguments[1])
        if "row_security_active" in statement:
            path, _ = self._identifiers(arguments[0], ".")
            return [Record({"row_security_active": path[-1] in self.row_security})]
        return self._select(statement)

    def _list_columns(
        self,
        label: str,
        path: Sequence[str],
        unwanted: Sequence[str],
    ) -> list[Record]:
        """
        List the columns of a table except for the ones with an unwanted type
        """
        return [
            Record({label: column}) for key, row in self.tables.items()
            if key[-len(path):] == tuple(path) for column in row
            if self.types.get(column, "text") not in unwanted
        ]

    def _select(self, statement: str) -> list[Record]:
        """
        Read the row of the table a statement names
        """
        self.reads.append(statement)
        if not self._read_only:
            self.unprotected_reads.append(statement)

        match = SELECT.fullmatch(statement)
        assert match is not None
        columns, column_tail = self._identifiers(match["columns"], ", ")
        path, tail = self._identifiers(match["rest"], ".")
        if column_tail or not ALLOWED_TAIL.fullmatch(tail):
            raise ServerError(f"injected: {column_tail or tail}")

        named = [key for key in self.tables if key[-len(path):] == tuple(path)]
        if not named:
            raise ServerError(f"table {path} does not exist")
        key = named[0]
        if key[-1] in self.forbidden | self.hidden:
            raise ServerError(f"permission denied for table {key[-1]}")
        row = self.tables[key]
        for column in columns:
            if column not in row:
                raise ServerError(f'column "{column}" does not exist')
        rows = self.sampled_rows if "TABLESAMPLE" in tail else 1
        return [Record({column: row[column] for column in columns})] * rows

    def _identifiers(self, text: str, separator: str) -> tuple[list[str], str]:
        """
        Read quoted identifiers from the start of a text
        """
        q = re.escape(self.quote)
        identifier = re.compile(rf"{q}((?:[^{q}]|{q}{q})*){q}")
        names: list[str] = []
        while match := identifier.match(text):
            names.append(match[1].replace(self.quote * 2, self.quote))
            text = text[match.end():]
            if not text.startswith(separator):
                break
            text = text.removeprefix(separator)
        return names, text


class FakePostgres:
    """
    Stands in for an asyncpg connection
    """
    def __init__(self, server: FakeServer) -> None:
        self._server = server

    async def execute(self, statement: str) -> str:
        self._server.run(statement)
        return ""

    async def fetch(self, statement: str, *arguments: Any) -> list[Record]:
        return self._server.run(statement, arguments)

    async def close(self) -> None:
        return None


class FakeMysql:
    """
    Stands in for an aiomysql connection and its cursor
    """
    def __init__(self, server: FakeServer) -> None:
        self._server = server
        self._rows: list[Record] = []

    def cursor(self, *_: Any) -> Self:
        return self

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_: object) -> None:
        return None

    async def execute(self, statement: str, arguments: Sequence[Any] = ()) -> int:
        self._rows = self._server.run(statement, arguments)
        return len(self._rows)

    async def fetchall(self) -> list[Record]:
        return self._rows

    def close(self) -> None:
        return None


@dataclass
class FakeMongo:
    """
    Holds collections and answers the calls a scan makes to pymongo

    A collection can be an exception, which reading it then raises.
    """
    collections: Mapping[str, list[dict[str, Any]] | Exception]
    database: str = ""
    is_closed: bool = False

    def __getitem__(self, database: str) -> "FakeMongoDatabase":
        self.database = database
        return FakeMongoDatabase(self)

    async def close(self) -> None:
        self.is_closed = True


@dataclass
class FakeMongoDatabase:
    """
    Stands in for a pymongo database
    """
    server: FakeMongo

    def __getitem__(self, collection: str) -> "FakeMongoCollection":
        return FakeMongoCollection(self.server.collections[collection])

    async def list_collection_names(self) -> list[str]:
        return list(self.server.collections)


@dataclass
class FakeMongoCollection:
    """
    Stands in for a pymongo collection
    """
    documents: list[dict[str, Any]] | Exception

    async def aggregate(self, pipeline: list[dict[str, Any]]) -> AsyncIterator[Any]:
        size = pipeline[0]["$sample"]["size"]

        async def cursor() -> AsyncIterator[Any]:
            if isinstance(self.documents, Exception):
                raise self.documents
            for document in self.documents[: size]:
                yield document

        return cursor()
