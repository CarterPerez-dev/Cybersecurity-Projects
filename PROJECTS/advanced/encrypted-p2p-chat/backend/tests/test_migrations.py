"""
©AngelaMos | 2026
test_migrations.py

Tests that the migrations and the models describe the same tables

Every script in alembic/versions runs on an empty SQLite database in memory, so
no server is needed. If somebody changes a model and forgets the migration, the
first test fails.

Tests:
  The migrations build exactly the tables that the models describe
  Undoing all of them leaves no table behind

Connects to:
  0001_initial.py - found in the folder and run like any later migration
  models/__init__.py - imports every model
"""

import importlib.util
from pathlib import Path

from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import create_engine, inspect
from sqlmodel import SQLModel

import app.models  # noqa: F401


VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"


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


def test_migrations_build_exactly_the_tables_the_models_describe() -> None:
    with create_engine("sqlite://").connect() as connection:
        context = MigrationContext.configure(connection)
        with Operations.context(context):
            for revision in _revisions():
                revision.upgrade()

        assert compare_metadata(context, SQLModel.metadata) == []


def test_migrations_can_be_undone() -> None:
    with create_engine("sqlite://").connect() as connection:
        with Operations.context(MigrationContext.configure(connection)):
            for revision in _revisions():
                revision.upgrade()
            for revision in reversed(_revisions()):
                revision.downgrade()

        assert inspect(connection).get_table_names() == []
