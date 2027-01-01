"""
©AngelaMos | 2026
test_migrations.py

Tests that the migrations and the models describe the same tables

Every script in alembic/versions runs on an SQLite database in memory, so no
server is needed. If somebody changes a model and forgets the migration, the
first test fails.

Tests:
  The migrations build exactly the tables that the models describe
  A row in each table survives every upgrade and downgrade after the first
  Undoing all of them leaves no table behind

Connects to:
  0001_initial.py - found in the folder and run like any later migration
  models/__init__.py - imports every model
"""

import importlib.util
from datetime import datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import Connection, MetaData, Table, create_engine, inspect
from sqlmodel import SQLModel

import app.models  # noqa: F401


VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"

SAMPLES = {
    "CHAR": uuid4().hex,
    "VARCHAR": "text",
    "INTEGER": 1,
    "BOOLEAN": True,
    "BLOB": b"bytes",
    "DATETIME": datetime.fromisoformat("2026-01-15T10:30:00"),
}


def _revisions() -> list:
    """
    Load the migration scripts, sorted by file name
    """
    modules = []
    for path in sorted(VERSIONS.glob("*.py")):
        spec = importlib.util.spec_from_file_location(path.stem, path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        modules.append(module)
    return modules


def _tables(connection: Connection) -> list[Table]:
    """
    The tables as they are in the database right now
    """
    metadata = MetaData()
    metadata.reflect(connection)
    return metadata.sorted_tables


def _stored(connection: Connection) -> dict[str, dict[str, Any]]:
    """
    The only row of every table
    """
    return {
        table.name: dict(connection.execute(table.select()).mappings().one())
        for table in _tables(connection)
    }


def test_migrations_build_exactly_the_tables_the_models_describe() -> None:
    with create_engine("sqlite://").connect() as connection:
        context = MigrationContext.configure(connection)
        with Operations.context(context):
            for revision in _revisions():
                revision.upgrade()

        assert compare_metadata(context, SQLModel.metadata) == []


def test_what_is_stored_survives_every_upgrade_and_downgrade() -> None:
    first, *later = _revisions()
    with (
            create_engine("sqlite://").connect() as connection,
            Operations.context(MigrationContext.configure(connection)),
    ):
        first.upgrade()
        for table in _tables(connection):
            row = {
                column.name: SAMPLES[column.type.__visit_name__]
                for column in table.columns
            }
            connection.execute(table.insert().values(row))
        before = _stored(connection)

        for revision in later:
            revision.upgrade()
        upgraded = _stored(connection)
        for revision in reversed(later):
            revision.downgrade()
        undone = _stored(connection)

    for table, row in before.items():
        assert upgraded[table].items() <= row.items()
        assert upgraded[table].items() <= undone[table].items()
        assert undone[table].keys() == row.keys()


def test_migrations_can_be_undone() -> None:
    with create_engine("sqlite://").connect() as connection:
        with Operations.context(MigrationContext.configure(connection)):
            for revision in _revisions():
                revision.upgrade()
            for revision in reversed(_revisions()):
                revision.downgrade()

        assert inspect(connection).get_table_names() == []
