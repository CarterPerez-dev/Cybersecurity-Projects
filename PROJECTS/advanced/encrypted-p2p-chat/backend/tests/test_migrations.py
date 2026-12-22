"""
©AngelaMos | 2026
test_migrations.py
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
