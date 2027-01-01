"""
©AngelaMos | 2026
test_migrations.py

Tests for the migrations on a real PostgreSQL server

Rows for older revisions are written in plain SQL, because the models only
know the latest schema.

Tests:
  The migrations build what the models describe, with labels and checks
  No foreign key is without an index
  Each one can be undone and applied again, base keeps no table of the app
  Addresses are put into lowercase, and two that clash stop the upgrade
  Of several tiers for one severity the latest is kept
  No range of bounties ends below its start
  A downgrade turns company accounts into users

Connects to:
  alembic/versions - the migrations under test
  Base.py - metadata of all models
  postgres/conftest.py - Migrations, and a connection to the database
"""

from uuid import uuid4

import pytest
from alembic.script import ScriptDirectory
from alembic.util import CommandError
from sqlalchemy import Enum, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncConnection

from core.Base import Base
from .conftest import Migrations


FIRST_REVISION = "801b86be184b"
CASE_SENSITIVE_REVISION = "de05481ca143"
REPEATED_TIERS_REVISION = "9a49dcc85ce6"
ANY_RANGE_REVISION = "5654448f6665"

ENUM_LABELS = text(
    """
    SELECT typname, array_agg(enumlabel::text ORDER BY enumsortorder)
    FROM pg_enum JOIN pg_type ON pg_type.oid = enumtypid
    GROUP BY typname
    """
)

CHECK_CONSTRAINTS = text(
    """
    SELECT conrelid::regclass::text, conname, pg_get_constraintdef(oid)
    FROM pg_constraint
    WHERE contype = 'c' AND connamespace = 'public'::regnamespace
    ORDER BY conrelid::regclass::text, conname
    """
)

FOREIGN_KEYS_WITHOUT_INDEX = text(
    """
    SELECT conname FROM pg_constraint
    WHERE contype = 'f' AND NOT EXISTS (
        SELECT FROM pg_index WHERE indrelid = conrelid AND indkey[0] = conkey[1]
    )
    """
)

ADD_USER = text(
    """
    INSERT INTO users
        (id, email, hashed_password, is_active, is_verified, role, token_version)
    VALUES
        (:id, :email, 'x', true, false, :role, 0)
    """
)

ADD_USER_WITH_REPUTATION = text(
    """
    INSERT INTO users
        (id, email, hashed_password, is_active, is_verified, role, token_version,
         reputation_score)
    VALUES
        (:id, :email, 'x', true, false, :role, 0, 0)
    """
)

ADD_PROGRAM = text(
    """
    INSERT INTO programs
        (id, company_id, name, slug, response_sla_hours, status, visibility)
    VALUES
        (:id, :company_id, :slug, :slug, 72, 'active', 'public')
    """
)

ADD_TIER = text(
    """
    INSERT INTO reward_tiers
        (id, program_id, severity, min_bounty, max_bounty, currency, created_at)
    VALUES
        (gen_random_uuid(), :program_id, :severity, :min_bounty, :max_bounty, 'USD',
         now() + make_interval(secs => :age))
    """
)


@pytest.mark.asyncio
async def test_enum_types_have_the_labels_the_models_use(
    migrations: Migrations,
    connection: AsyncConnection,
):
    """
    Every value the code can store exists in the database

    Alembic does not compare enum labels, so nothing else reports a missing one
    """
    await migrations.upgrade()

    rows = await connection.execute(ENUM_LABELS)
    stored = dict(rows.all())

    used = {
        column.type.name: list(column.type.enums)
        for table in Base.metadata.tables.values()
        for column in table.columns
        if isinstance(column.type, Enum)
    }
    assert stored == used


@pytest.mark.asyncio
async def test_migrations_build_the_schema_the_models_describe(migrations: Migrations):
    """
    Autogenerate has nothing to add after the last migration
    """
    await migrations.upgrade()

    await migrations.check()


@pytest.mark.asyncio
async def test_check_constraints_are_the_same_in_models_and_migrations(
    migrations: Migrations,
    connection: AsyncConnection,
):
    """
    Autogenerate does not compare them, and the tests on SQLite have those of the models
    """
    await migrations.upgrade()
    migrated = (await connection.execute(CHECK_CONSTRAINTS)).all()

    await migrations.downgrade("base")
    await connection.run_sync(Base.metadata.create_all)
    described = (await connection.execute(CHECK_CONSTRAINTS)).all()

    assert described
    assert migrated == described


@pytest.mark.asyncio
async def test_every_foreign_key_has_an_index(
    migrations: Migrations,
    connection: AsyncConnection,
):
    """
    PostgreSQL reads the whole table for each deleted row otherwise, and the deletion of
    a program or an account with many reports never ends in time
    """
    await migrations.upgrade()

    missing = await connection.scalars(FOREIGN_KEYS_WITHOUT_INDEX)

    assert missing.all() == []


@pytest.mark.asyncio
async def test_every_migration_can_be_undone_and_applied_again(migrations: Migrations):
    """
    A rollback leaves nothing behind that stops the next start
    """
    script = ScriptDirectory.from_config(migrations.config)

    for revision in reversed(list(script.walk_revisions())):
        await migrations.upgrade(revision.revision)
        await migrations.downgrade("-1")
        await migrations.upgrade(revision.revision)


@pytest.mark.asyncio
async def test_full_downgrade_removes_every_table_and_type(
    migrations: Migrations,
    connection: AsyncConnection,
):
    """
    Only Alembic's own bookkeeping survives a downgrade to base
    """
    await migrations.upgrade()
    await migrations.downgrade("base")

    tables = await connection.scalars(
        text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")
    )
    assert tables.all() == ["alembic_version"]
    assert (await connection.execute(ENUM_LABELS)).all() == []


@pytest.mark.asyncio
async def test_upgrade_keeps_accounts_from_the_first_revision(
    migrations: Migrations,
    connection: AsyncConnection,
):
    """
    No later column stumbles over users who have no value for it
    """
    await migrations.upgrade(FIRST_REVISION)
    await connection.execute(
        ADD_USER,
        {
            "id": uuid4(),
            "email": "early@example.com",
            "role": "user"
        },
    )

    await migrations.upgrade()

    emails = await connection.scalars(text("SELECT email FROM users"))
    assert emails.all() == ["early@example.com"]


@pytest.mark.asyncio
async def test_upgrade_lowercases_stored_addresses(
    migrations: Migrations,
    connection: AsyncConnection,
):
    """
    Accounts created with capitals can still sign in afterwards
    """
    await migrations.upgrade(CASE_SENSITIVE_REVISION)
    for email in ("Bob@example.com", "alice@example.com"):
        await connection.execute(
            ADD_USER_WITH_REPUTATION,
            {
                "id": uuid4(),
                "email": email,
                "role": "user"
            },
        )

    await migrations.upgrade()

    emails = await connection.scalars(text("SELECT email FROM users ORDER BY email"))
    assert emails.all() == ["alice@example.com", "bob@example.com"]


@pytest.mark.asyncio
async def test_upgrade_stops_at_accounts_that_differ_only_by_case(
    migrations: Migrations,
    connection: AsyncConnection,
):
    """
    An operator decides which account is real, and nothing changes until then
    """
    await migrations.upgrade(CASE_SENSITIVE_REVISION)
    emails = ["Admin@example.com", "admin@example.com", "Other@example.com"]
    for email in emails:
        await connection.execute(
            ADD_USER_WITH_REPUTATION,
            {
                "id": uuid4(),
                "email": email,
                "role": "admin"
            },
        )

    with pytest.raises(CommandError) as stopped:
        await migrations.upgrade()

    assert "Admin@example.com, admin@example.com" in str(stopped.value)
    assert "Other@example.com" not in str(stopped.value)
    kept = await connection.scalars(text("SELECT email FROM users"))
    assert sorted(kept.all()) == sorted(emails)


@pytest.mark.asyncio
async def test_upgrade_keeps_the_latest_tier_of_each_severity(
    migrations: Migrations,
    connection: AsyncConnection,
):
    """
    The reward editor shows the latest one, so the next save would have kept it too
    """
    await migrations.upgrade(REPEATED_TIERS_REVISION)
    company_id, acme, other = uuid4(), uuid4(), uuid4()
    await connection.execute(
        ADD_USER_WITH_REPUTATION,
        {
            "id": company_id,
            "email": "company@example.com",
            "role": "user"
        },
    )
    for program_id, slug in ((acme, "acme"), (other, "other")):
        await connection.execute(
            ADD_PROGRAM,
            {
                "id": program_id,
                "company_id": company_id,
                "slug": slug
            },
        )
    tiers = [
        (acme,
         "high",
         100,
         0.0),
        (acme,
         "high",
         300,
         2.0),
        (acme,
         "high",
         200,
         1.0),
        (acme,
         "low",
         50,
         0.0),
        (other,
         "high",
         900,
         0.0),
    ]
    for program_id, severity, max_bounty, age in tiers:
        await connection.execute(
            ADD_TIER,
            {
                "program_id": program_id,
                "severity": severity,
                "min_bounty": 0,
                "max_bounty": max_bounty,
                "age": age,
            },
        )

    await migrations.upgrade()

    kept = await connection.scalars(text("SELECT max_bounty FROM reward_tiers"))
    assert sorted(kept.all()) == [50, 300, 900]
    with pytest.raises(IntegrityError, match = "uq_reward_tiers_program_id"):
        await connection.execute(
            ADD_TIER,
            {
                "program_id": acme,
                "severity": "high",
                "min_bounty": 0,
                "max_bounty": 400,
                "age": 3.0
            },
        )


@pytest.mark.asyncio
async def test_upgrade_raises_a_maximum_that_is_below_its_minimum(
    migrations: Migrations,
    connection: AsyncConnection,
):
    """
    Visitors see such a range on the program page, and no other can be stored after it
    """
    await migrations.upgrade(ANY_RANGE_REVISION)
    company_id, acme = uuid4(), uuid4()
    await connection.execute(
        ADD_USER,
        {
            "id": company_id,
            "email": "company@example.com",
            "role": "company"
        },
    )
    await connection.execute(
        ADD_PROGRAM,
        {
            "id": acme,
            "company_id": company_id,
            "slug": "acme"
        },
    )

    async def add_tier(severity: str, min_bounty: int, max_bounty: int) -> None:
        await connection.execute(
            ADD_TIER,
            {
                "program_id": acme,
                "severity": severity,
                "min_bounty": min_bounty,
                "max_bounty": max_bounty,
                "age": 0.0,
            },
        )

    await add_tier("low", 5000, 0)
    await add_tier("high", 9950, 123450)
    await migrations.upgrade()

    ranges = await connection.execute(
        text("SELECT min_bounty, max_bounty FROM reward_tiers ORDER BY min_bounty")
    )
    assert ranges.all() == [(5000, 5000), (9950, 123450)]
    with pytest.raises(IntegrityError, match = "ck_reward_tiers_bounty_range"):
        await add_tier("medium", 5000, 4999)


@pytest.mark.asyncio
async def test_company_accounts_become_users_on_downgrade(
    migrations: Migrations,
    connection: AsyncConnection,
):
    """
    Removing the company role keeps the accounts that had it
    """
    await migrations.upgrade()
    await connection.execute(
        ADD_USER,
        {
            "id": uuid4(),
            "email": "company@example.com",
            "role": "company"
        },
    )

    await migrations.downgrade(CASE_SENSITIVE_REVISION)

    roles = await connection.scalars(text("SELECT role::text FROM users"))
    assert roles.all() == ["user"]
