"""
©AngelaMos | 2026
test_migrations.py

Tests that the migrations build the schema the models
describe, from an empty database and from one that already
has tables

alembic check compares the migrated database with the models
the way autogenerate does, so a changed model without a
migration fails here if autogenerate can see the change. It
cannot see every one. It does not compare server defaults,
conditions of indexes, primary keys, or CHECK constraints,
for example, and on SQLite, which these tests use, a timestamp
with a timezone looks like one without. Such a change needs
its migration even though these tests pass

A database whose tables were made without Alembic has no
recorded revision and may hold several active versions of a
model. It has to reach the same schema without losing a row

Connects to:
  core/migrations - upgrade_database, alembic_config
  alembic/        - env.py and the revisions
  cli/main        - _write_metadata
"""

import asyncio
import logging
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from alembic import command
from sqlalchemy import Connection, inspect, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from app.config import settings
from app.core.migrations import alembic_config, upgrade_database
from cli.main import _write_metadata


FIRST_REVISION = "65c8ac60f6f6"

ADD_EVENT_TO_FIRST_SCHEMA = """
INSERT INTO threat_events (
    id, created_at, source_ip, request_method, request_path, status_code,
    response_size, user_agent, threat_score, severity, component_scores,
    feature_vector, model_version, reviewed
) VALUES (
    :id, '2026-12-22 15:00:00', '203.0.113.7', 'GET', '/search', 200, 512,
    'curl/8.11.1', 0.9, 'HIGH', '{}', '[]', :model_version, FALSE
)
"""

ADD_MODEL = """
INSERT INTO model_metadata (
    id, created_at, model_type, version, training_samples, metrics, artifact_path,
    is_active
) VALUES (:id, :created_at, :model_type, :version, 100, '{}', 'model.onnx', TRUE)
"""

ACTIVE_MODELS = "SELECT model_type, version FROM model_metadata WHERE is_active"


@pytest.fixture
async def engine(tmp_path: Path) -> AsyncIterator[AsyncEngine]:
    """
    Empty SQLite database in a file
    """
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path}/vigil.db")
    yield engine
    await engine.dispose()


async def _check(engine: AsyncEngine) -> None:
    """
    Fail if autogenerate would write a migration for this database
    """
    async with engine.begin() as connection:
        await connection.run_sync(lambda sync: command.check(alembic_config(sync)))


def _create_tables_without_alembic(connection: Connection) -> None:
    """
    The first schema with rows in it, no recorded revision, and an index on
    active models that is not unique
    """
    command.upgrade(alembic_config(connection), FIRST_REVISION)
    for statement in (
            "DROP TABLE alembic_version",
            "DROP INDEX idx_model_metadata_active",
            "CREATE INDEX idx_model_metadata_active ON model_metadata (model_type)",
    ):
        connection.execute(text(statement))
    connection.execute(
        text(ADD_EVENT_TO_FIRST_SCHEMA),
        {
            "id": f"{1:032}",
            "model_version": "hybrid"
        },
    )
    models = [
        ("autoencoder",
         "old"),
        ("autoencoder",
         "new"),
        ("random_forest",
         "only"),
    ]
    for i, (model_type, version) in enumerate(models):
        connection.execute(
            text(ADD_MODEL),
            {
                "id": f"{i:032}",
                "created_at": f"2026-12-22 15:00:0{i}",
                "model_type": model_type,
                "version": version,
            },
        )


async def test_empty_database_gets_the_schema_of_the_models(
    engine: AsyncEngine,
) -> None:
    """
    Every table, column, and index of the models exists after an upgrade
    """
    await upgrade_database(engine)

    async with engine.connect() as connection:
        tables = await connection.run_sync(lambda sync: inspect(sync).get_table_names())
    assert {"threat_events", "model_metadata", "alembic_version"} <= {*tables}
    await _check(engine)


async def test_database_without_a_recorded_revision_is_adopted(
    engine: AsyncEngine,
) -> None:
    """
    Tables that exist are kept with their rows and brought up to date
    """
    async with engine.begin() as connection:
        await connection.run_sync(_create_tables_without_alembic)

    await upgrade_database(engine)

    await _check(engine)
    async with engine.connect() as connection:
        events = await connection.execute(text("SELECT source_ip FROM threat_events"))
        active = await connection.execute(text(ACTIVE_MODELS))
        models = await connection.execute(text("SELECT version FROM model_metadata"))
        assert events.scalars().all() == ["203.0.113.7"]
        assert {tuple(row)
                for row in active} == {
                    ("autoencoder",
                     "new"),
                    ("random_forest",
                     "only"),
                }
        assert {*models.scalars()} == {"old", "new", "only"}


async def test_events_of_the_first_schema_get_the_time_they_were_stored(
    engine: AsyncEngine,
) -> None:
    """
    That is the closest there is to the time of their request. Their version
    is a detection mode and names no models
    """
    async with engine.begin() as connection:
        await connection.run_sync(
            lambda sync: command.upgrade(alembic_config(sync), FIRST_REVISION)
        )
        for i, mode in enumerate(("hybrid", "rules")):
            await connection.execute(
                text(ADD_EVENT_TO_FIRST_SCHEMA),
                {
                    "id": f"{i:032}",
                    "model_version": mode
                },
            )

    await upgrade_database(engine)

    async with engine.connect() as connection:
        events = await connection.execute(
            text("SELECT requested_at = created_at, model_version FROM threat_events")
        )
        assert [tuple(event) for event in events] == [(True, None)] * 2


async def test_models_lose_numbers_that_are_not_their_own(engine: AsyncEngine) -> None:
    """
    Up to this revision every model had the metrics of the ensemble and the
    threshold of the autoencoder
    """
    async with engine.begin() as connection:
        await connection.run_sync(
            lambda sync: command.upgrade(alembic_config(sync), "7be69f47c102")
        )
        for i, model_type in enumerate(("autoencoder", "random_forest")):
            await connection.execute(
                text(ADD_MODEL),
                {
                    "id": f"{i:032}",
                    "created_at": "2026-12-22 15:00:00",
                    "model_type": model_type,
                    "version": "a",
                },
            )
        await connection.execute(
            text(
                "UPDATE model_metadata SET metrics = '{\"f1\": 1.0}', threshold = 0.5"
            )
        )

    await upgrade_database(engine)

    async with engine.connect() as connection:
        models = await connection.execute(
            text("SELECT metrics, threshold FROM model_metadata ORDER BY model_type")
        )
        assert [tuple(model) for model in models] == [("{}", 0.5), ("{}", None)]


async def test_stored_locations_get_a_publisher(engine: AsyncEngine) -> None:
    """
    The page can credit MaxMind for the locations it shows of old events, and
    nobody for an event without one
    """
    async with engine.begin() as connection:
        await connection.run_sync(
            lambda sync: command.upgrade(alembic_config(sync), FIRST_REVISION)
        )
        for i in range(3):
            await connection.execute(
                text(ADD_EVENT_TO_FIRST_SCHEMA),
                {
                    "id": f"{i:032}",
                    "model_version": "rules"
                },
            )
        await connection.execute(
            text("UPDATE threat_events SET geo_country = 'US' WHERE id = :id"),
            {"id": f"{1:032}"},
        )
        await connection.execute(
            text(
                "UPDATE threat_events SET geo_lat = 1.5, geo_lon = 2.5 WHERE id = :id"
            ),
            {"id": f"{2:032}"},
        )

    await upgrade_database(engine)

    async with engine.connect() as connection:
        sources = await connection.execute(
            text("SELECT geo_source FROM threat_events ORDER BY id")
        )
        assert [*sources.scalars()] == [None, "MaxMind", "MaxMind"]


async def test_second_upgrade_changes_nothing(engine: AsyncEngine) -> None:
    """
    Every start of the backend runs the upgrade
    """
    await upgrade_database(engine)
    async with engine.begin() as connection:
        await connection.execute(
            text(ADD_MODEL),
            {
                "id": "1",
                "created_at": "2026-12-22 15:00:00",
                "model_type": "autoencoder",
                "version": "a",
            },
        )

    await upgrade_database(engine)

    async with engine.connect() as connection:
        active = await connection.execute(text(ACTIVE_MODELS))
        assert [tuple(model) for model in active] == [("autoencoder", "a")]


async def test_upgrade_leaves_the_logging_setup_alone(engine: AsyncEngine) -> None:
    """
    alembic.ini configures logging for the command line, and the backend has
    its own format
    """
    handlers, level = [*logging.root.handlers], logging.root.level

    await upgrade_database(engine)

    assert (logging.root.handlers, logging.root.level) == (handlers, level)


async def test_one_version_of_a_model_can_be_active(engine: AsyncEngine) -> None:
    """
    The database refuses a second active version of the same model
    """
    await upgrade_database(engine)
    model = {
        "created_at": "2026-12-22 15:00:00",
        "model_type": "autoencoder",
        "version": "a",
    }
    async with engine.begin() as connection:
        await connection.execute(text(ADD_MODEL), {"id": "1", **model})

    with pytest.raises(IntegrityError):
        async with engine.begin() as connection:
            await connection.execute(text(ADD_MODEL), {"id": "2", **model})


def test_training_can_be_the_first_to_use_the_database(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    The container trains before the backend has started once
    """
    url = f"sqlite+aiosqlite:///{tmp_path}/vigil.db"
    monkeypatch.setattr(settings, "database_url", url)
    for name in ("ae.onnx", "rf.onnx", "if.onnx"):
        (tmp_path / name).write_bytes(name.encode())

    asyncio.run(_write_metadata(tmp_path, 300, None, None, 0.5))

    async def verify() -> None:
        """
        Check the schema, and that the ensemble and its three models are active
        """
        engine = create_async_engine(url)
        await _check(engine)
        async with engine.connect() as connection:
            active = await connection.execute(text(ACTIVE_MODELS))
            assert len(active.all()) == 4
        await engine.dispose()

    asyncio.run(verify())
