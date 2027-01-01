"""
©AngelaMos | 2026
test_prekey_service.py

Tests for storing public keys and handing out prekey bundles

Tests:
  A one-time prekey is handed out once, even if it is uploaded again later
  A bundle works without a one-time prekey, but not before any keys exist
  Uploading the same keys twice changes nothing
  A new signed prekey keeps the one-time prekeys, a new identity retires them
  Keys for an unknown user are refused

Connects to:
  prekey_service.py - the service under test
  conftest.py - db_session and test_user
"""

from datetime import UTC, datetime
from uuid import uuid4

import pytest
from sqlalchemy.ext.asyncio import AsyncSession
from sqlmodel import select

from app.core.exceptions import InvalidDataError, UserNotFoundError
from app.models.SignedPrekey import SignedPrekey
from app.models.User import User
from app.services.prekey_service import PublishedKeys, prekey_service


async def _publish(
    session: AsyncSession,
    user: User,
    *one_time_prekeys: str,
    identity: str = "ik1",
    signed: str = "spk1",
) -> PublishedKeys:
    """
    Upload made-up keys for a user
    """
    return await prekey_service.store_client_keys(
        session,
        user.id,
        identity_key = identity,
        identity_key_ed25519 = f"{identity}-ed",
        signed_prekey = signed,
        signed_prekey_signature = f"{signed}-sig",
        one_time_prekeys = list(one_time_prekeys),
    )


async def _spend(session: AsyncSession, user: User) -> str | None:
    """
    Fetch a bundle and return the one-time prekey in it
    """
    return (await prekey_service.get_prekey_bundle(session, user.id)).one_time_prekey


async def test_each_one_time_prekey_is_handed_out_once(
    db_session: AsyncSession,
    test_user: User,
) -> None:
    await _publish(db_session, test_user, "opk1", "opk2")

    spent = [await _spend(db_session, test_user) for _ in range(3)]

    assert spent == ["opk1", "opk2", None]


async def test_a_bundle_still_works_when_one_time_prekeys_run_out(
    db_session: AsyncSession,
    test_user: User,
) -> None:
    await _publish(db_session, test_user)

    before = datetime.now(UTC)
    bundle = await prekey_service.get_prekey_bundle(db_session, test_user.id)

    assert bundle.identity_key == "ik1"
    assert bundle.signed_prekey_signature == "spk1-sig"
    assert bundle.one_time_prekey is None
    assert before <= bundle.issued_at <= datetime.now(UTC)


async def test_a_bundle_needs_keys_to_exist(
    db_session: AsyncSession,
    test_user: User,
) -> None:
    with pytest.raises(InvalidDataError):
        await prekey_service.get_prekey_bundle(db_session, test_user.id)


async def test_keys_cannot_be_stored_for_an_unknown_user(
    db_session: AsyncSession,
) -> None:
    ghost = User(id = uuid4(), username = "ghost")

    with pytest.raises(UserNotFoundError):
        await _publish(db_session, ghost, "opk1")


async def test_uploading_a_spent_prekey_again_does_not_revive_it(
    db_session: AsyncSession,
    test_user: User,
) -> None:
    await _publish(db_session, test_user, "opk1", "opk2")
    assert await _spend(db_session, test_user) == "opk1"

    published = await _publish(db_session, test_user, "opk1", "opk2", "opk3")

    assert published.one_time_prekeys_left == 2
    assert await _spend(db_session, test_user) == "opk2"
    assert await _spend(db_session, test_user) == "opk3"


async def test_repeating_an_upload_changes_nothing(
    db_session: AsyncSession,
    test_user: User,
) -> None:
    first = await _publish(db_session, test_user, "opk1", "opk1", "opk2")
    second = await _publish(db_session, test_user, "opk1", "opk2")

    signed = (await db_session.exec(select(SignedPrekey))).all()
    assert first == second == PublishedKeys("ik1", "spk1", 2)
    assert len(signed) == 1


async def test_rotating_the_signed_prekey_keeps_one_time_prekeys(
    db_session: AsyncSession,
    test_user: User,
) -> None:
    await _publish(db_session, test_user, "opk1")
    await _publish(db_session, test_user, signed = "spk2")

    bundle = await prekey_service.get_prekey_bundle(db_session, test_user.id)

    assert bundle.signed_prekey == "spk2"
    assert bundle.one_time_prekey == "opk1"


async def test_a_new_identity_retires_prekeys_of_the_old_one(
    db_session: AsyncSession,
    test_user: User,
) -> None:
    await _publish(db_session, test_user, "old1", "old2")
    await _publish(db_session, test_user, "new1", identity = "ik2", signed = "spk2")

    bundle = await prekey_service.get_prekey_bundle(db_session, test_user.id)

    assert (bundle.identity_key, bundle.one_time_prekey) == ("ik2", "new1")
    assert await _spend(db_session, test_user) is None
