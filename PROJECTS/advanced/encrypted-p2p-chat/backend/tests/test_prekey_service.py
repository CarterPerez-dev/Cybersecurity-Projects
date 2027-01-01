"""
©AngelaMos | 2026
test_prekey_service.py

Tests for storing public keys and handing out prekey bundles

Tests:
  A one-time prekey is handed out once, even if it is uploaded again later
  A bundle works without a one-time prekey, but not before any keys exist
  Uploading the same keys twice changes nothing
  A new signed prekey keeps the one-time prekeys, a new identity retires them
  A signature that does not fit is refused, and a new signing key brings its own
  Keys for an unknown user are refused

Connects to:
  prekey_service.py - the service under test
  conftest.py - db_session and test_user
  client_keys.py - signing keys of the identities
"""

from collections import defaultdict
from dataclasses import replace
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlmodel import select

from app.core.exceptions import InvalidDataError, UserNotFoundError
from app.models.SignedPrekey import SignedPrekey
from app.models.User import User
from app.services.prekey_service import PublishedKeys, prekey_service
from tests.client_keys import Signer


SIGNERS: defaultdict[str, Signer] = defaultdict(Signer)


async def _publish(
    session: AsyncSession,
    user: User,
    *one_time_prekeys: str,
    identity: str = "ik1",
    signed: str = "spk1",
    signer: Signer | None = None,
    **changes: str,
) -> PublishedKeys:
    """
    Upload made-up keys with a signature that fits, apart from the given changes
    """
    signer = signer or SIGNERS[identity]
    keys = {
        "identity_key": identity,
        "identity_key_ed25519": signer.public_key,
        "signed_prekey": signed,
        "signed_prekey_signature": signer.sign(signed),
        **changes,
    }
    return await prekey_service.store_client_keys(
        session,
        user.id,
        **keys,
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
    assert bundle.signed_prekey_signature == SIGNERS["ik1"].sign("spk1")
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
    assert first == second == PublishedKeys(
        identity_key = "ik1",
        identity_key_ed25519 = SIGNERS["ik1"].public_key,
        signed_prekey = "spk1",
        signed_prekey_signature = SIGNERS["ik1"].sign("spk1"),
        one_time_prekeys_left = 2,
    )
    assert len(signed) == 1


async def test_a_new_signing_key_brings_its_own_signature(
    db_session: AsyncSession,
    test_user: User,
) -> None:
    before = await _publish(db_session, test_user, "opk1")
    renewed = Signer()

    after = await _publish(db_session, test_user, signer = renewed)

    bundle = await prekey_service.get_prekey_bundle(db_session, test_user.id)
    assert bundle.identity_key_ed25519 == renewed.public_key
    assert bundle.signed_prekey_signature == renewed.sign("spk1")
    assert after == replace(
        before,
        identity_key_ed25519 = renewed.public_key,
        signed_prekey_signature = renewed.sign("spk1"),
    )


@pytest.mark.parametrize(
    "changes",
    [
        {
            "signed_prekey_signature": Signer().sign("spk1")
        },
        {
            "signed_prekey_signature": SIGNERS["ik1"].sign("spk2")
        },
        {
            "signed_prekey_signature": "sig"
        },
        {
            "identity_key_ed25519": Signer().public_key
        },
        {
            "identity_key_ed25519": "ik-ed"
        },
        {
            "signed_prekey": "spk2"
        },
    ],
    ids = [
        "signed by somebody else",
        "signature of another prekey",
        "not a signature",
        "another signing key",
        "not a signing key",
        "another prekey",
    ],
)
async def test_a_signature_that_does_not_fit_is_refused_and_changes_nothing(
    db_session: AsyncSession,
    sessions: async_sessionmaker[AsyncSession],
    test_user: User,
    changes: dict[str,
                  str],
) -> None:
    before = await _publish(db_session, test_user, "opk1")

    with pytest.raises(InvalidDataError, match = "signature"):
        await _publish(db_session, test_user, "opk2", **changes)

    async with sessions() as later:
        after = await prekey_service.get_published_keys(later, test_user.id)
    assert after == before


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
