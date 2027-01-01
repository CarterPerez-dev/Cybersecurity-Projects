"""
©AngelaMos | 2026
test_api.py

Tests for the HTTP API, with the whole app on databases that need no server

Tests:
  A passkey registers, signs out and signs in again, and a challenge works once
  A copied passkey and a deactivated account cannot sign in
  Of two people who register the same name, the first to finish gets it
  Usernames ignore case, and a display name cannot imitate a username
  Every private route refuses a forged session
  Users can only publish their own keys, and uploads that are too big or not
    signed are refused
  Two people share one room, nobody else can tell that it exists, and only its
    owner can delete it
  Search takes wildcards literally, and finds neither oneself nor accounts that
    were deactivated
  Too many requests from one address are refused, those of others are not
  /health fails while a database is down, and database errors keep their details
  Only development describes the API to visitors

Connects to:
  auth.py, encryption.py, rooms.py (api) - the routes under test
  conftest.py - the app, clients for it and users who are signed in
  authenticator.py, client_keys.py - passkeys and signing keys in software
"""

import json
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient, Response
from pydantic import ValidationError
from sqlalchemy import update
from sqlmodel import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.config import (
    RATE_LIMIT_AUTH_BEGIN,
    RATE_LIMIT_AUTH_COMPLETE,
    RATE_LIMIT_PREKEY_BUNDLE,
    RATE_LIMIT_REGISTER_BEGIN,
    RATE_LIMIT_USER_SEARCH,
    SESSION_COOKIE_NAME,
    settings,
)
from app.core.exceptions import DatabaseError
from app.factory import create_app
from app.models.User import User
from app.schemas.auth import RegistrationBeginRequest
from tests.authenticator import SoftAuthenticator
from tests.client_keys import Signer
from tests.conftest import KEYS


async def _sign_in(client: AsyncClient, passkey: SoftAuthenticator) -> Response:
    """
    Sign in with a passkey and return the last answer
    """
    begun = await client.post("/auth/authenticate/begin", json = {})
    return await client.post(
        "/auth/authenticate/complete",
        json = {"credential": passkey.authenticate(begun.json())},
    )


async def _deactivate(
    sessions: async_sessionmaker[AsyncSession],
    account: dict[str,
                  Any],
) -> None:
    """
    Deactivate an account the way an administrator would, in the database
    """
    async with sessions() as session:
        await session.exec(
            update(User).where(User.id == UUID(account["id"])
                               ).values(is_active = False)
        )
        await session.commit()


async def test_a_passkey_registers_signs_out_and_signs_back_in(
    browser,
    register,
) -> None:
    passkey = SoftAuthenticator(settings.RP_ORIGIN)
    async with browser() as client:
        user = await register(client, "alice", passkey)
        assert (await client.get("/auth/me")).json()["id"] == user["id"]

        await client.post("/auth/logout")
        assert (await client.get("/auth/me")).status_code == 401

        begun = await client.post("/auth/authenticate/begin", json = {})
        done = await client.post(
            "/auth/authenticate/complete",
            json = {"credential": passkey.authenticate(begun.json())},
        )
        assert done.status_code == 200
        assert (await client.get("/auth/me")).json()["id"] == user["id"]


async def test_signing_in_by_name_says_how_to_reach_the_passkey(
    browser,
    register,
) -> None:
    phone = SoftAuthenticator(
        settings.RP_ORIGIN,
        transports = ("internal",
                      "hybrid",
                      "hybrid",
                      "telepathy"),
    )
    async with browser() as client:
        await register(client, "alice", phone)
        await register(client, "bob")

        known, silent = [
            (
                await client.post("/auth/authenticate/begin",
                                  json = {"username": name})
            ).json()["allowCredentials"]
            for name in ("alice", "bob")
        ]

        assert [passkey["transports"] for passkey in known] == [["hybrid", "internal"]]
        assert "transports" not in silent[0]


async def test_a_challenge_can_only_be_answered_once(browser, register) -> None:
    passkey = SoftAuthenticator(settings.RP_ORIGIN)
    async with browser() as client:
        await register(client, "alice", passkey)
        begun = await client.post("/auth/authenticate/begin", json = {})
        answer = {"credential": passkey.authenticate(begun.json())}

        assert (
            await client.post("/auth/authenticate/complete",
                              json = answer)
        ).status_code == 200
        assert (
            await client.post("/auth/authenticate/complete",
                              json = answer)
        ).status_code == 400


async def test_a_copied_passkey_is_refused_once_the_original_was_used(
    browser,
    register,
) -> None:
    passkey = SoftAuthenticator(settings.RP_ORIGIN)
    async with browser() as client:
        await register(client, "alice", passkey)
        copied_at = passkey.sign_count
        original = await _sign_in(client, passkey)

        passkey.sign_count = copied_at
        copy = await _sign_in(client, passkey)

    assert (original.status_code, copy.status_code) == (200, 401)


async def test_a_deactivated_account_cannot_sign_in(
    browser,
    register,
    sessions: async_sessionmaker[AsyncSession],
) -> None:
    passkey = SoftAuthenticator(settings.RP_ORIGIN)
    async with browser() as client:
        account = await register(client, "alice", passkey)
        await _deactivate(sessions, account)

        refused = await _sign_in(client, passkey)

    assert refused.status_code == 403
    assert "set-cookie" not in refused.headers


async def test_someone_else_starting_the_same_name_does_not_break_yours(
    browser,
) -> None:
    mine, theirs = (SoftAuthenticator(settings.RP_ORIGIN) for _ in range(2))
    name = {"username": "alice", "display_name": "Alice"}
    async with browser() as client:
        begun = (await client.post("/auth/register/begin", json = name)).json()
        rival = (await client.post("/auth/register/begin", json = name)).json()

        first = await client.post(
            "/auth/register/complete",
            json = {
                "username": "alice",
                "credential": mine.register(begun)
            },
        )
        second = await client.post(
            "/auth/register/complete",
            json = {
                "username": "alice",
                "credential": theirs.register(rival)
            },
        )

    assert first.status_code == 201
    assert second.status_code == 409


async def test_a_name_differing_only_in_case_is_the_same_name(
    browser,
    register,
) -> None:
    async with browser() as client:
        await register(client, "Alice")
        again = await client.post(
            "/auth/register/begin",
            json = {
                "username": "ALICE",
                "display_name": "Impostor"
            },
        )

    assert again.status_code == 409


@pytest.mark.parametrize("name", ["O'Brien", "José", "Ngọc-Anh", "हिन्दी", " J. R. 2 "])
def test_display_names_from_everywhere_are_welcome(name: str) -> None:
    request = RegistrationBeginRequest(username = "alice", display_name = name)
    assert request.display_name == name.strip()


@pytest.mark.parametrize(
    "name",
    [
        "Bob (@bob)",
        "Bob\N{ZERO WIDTH SPACE}",
        "\N{RIGHT-TO-LEFT OVERRIDE}boB",
        "Bob\nonline",
        "   "
    ],
)
def test_a_display_name_cannot_pretend_to_be_more_than_a_name(name: str) -> None:
    with pytest.raises(ValidationError):
        RegistrationBeginRequest(username = "mallory", display_name = name)


async def test_a_passkey_that_cannot_be_saved_leaves_no_account_behind(
    browser,
    register,
    sessions: async_sessionmaker[AsyncSession],
) -> None:
    passkey = SoftAuthenticator(settings.RP_ORIGIN)
    async with browser() as client:
        await register(client, "alice", passkey)
        begun = await client.post(
            "/auth/register/begin",
            json = {
                "username": "bob",
                "display_name": "Bob"
            },
        )
        reused = await client.post(
            "/auth/register/complete",
            json = {
                "username": "bob",
                "credential": passkey.register(begun.json())
            },
        )

    assert reused.status_code == 500
    async with sessions() as session:
        names = (await session.exec(select(User.username))).all()
    assert names == ["alice"]


@pytest.mark.parametrize(
    ("method",
     "path"),
    [
        ("GET",
         "/auth/me"),
        ("GET",
         "/rooms"),
        ("POST",
         "/rooms"),
        ("GET",
         "/rooms/rooms:r1"),
        ("GET",
         "/rooms/rooms:r1/messages"),
        ("DELETE",
         "/rooms/rooms:r1"),
        ("POST",
         "/auth/users/search"),
        ("GET",
         "/encryption/keys"),
        ("POST",
         "/encryption/keys"),
        ("GET",
         f"/encryption/prekey-bundle/{uuid4()}"),
    ],
)
async def test_every_private_route_needs_a_session(
    browser,
    method: str,
    path: str,
) -> None:
    async with browser() as client:
        client.cookies.set(SESSION_COOKIE_NAME, "forged")
        response = await client.request(method, path, json = KEYS)

    assert response.status_code == 401


async def test_a_user_can_only_publish_their_own_keys(browser, register) -> None:
    async with browser() as alice, browser() as mallory:
        victim = await register(alice, "alice")
        await register(mallory, "mallory")
        await alice.post("/encryption/keys", json = KEYS)

        forged = {**KEYS, "identity_key": "evil", "user_id": victim["id"]}
        for path in ("/encryption/keys", f"/encryption/upload-keys/{victim['id']}"):
            await mallory.post(path, json = forged)
        bundle = await mallory.get(f"/encryption/prekey-bundle/{victim['id']}")

    assert bundle.json()["identity_key"] == "ik"


async def test_a_client_can_see_how_many_prekeys_are_left(browser, register) -> None:
    async with browser() as alice, browser() as bob:
        user = await register(alice, "alice")
        await register(bob, "bob")
        assert (await alice.get("/encryption/keys")).json()["identity_key"] is None

        published = (await alice.post("/encryption/keys", json = KEYS)).json()
        await bob.get(f"/encryption/prekey-bundle/{user['id']}")
        after = (await alice.get("/encryption/keys")).json()

    assert published["one_time_prekeys_left"] == 2
    assert after["one_time_prekeys_left"] == 1


async def test_a_client_can_see_every_key_that_the_server_hands_out_for_it(
    browser,
    register,
) -> None:
    async with browser() as alice, browser() as bob:
        user = await register(alice, "alice")
        await register(bob, "bob")
        await alice.post("/encryption/keys", json = KEYS)

        published = (await alice.get("/encryption/keys")).json()
        bundle = (await bob.get(f"/encryption/prekey-bundle/{user['id']}")).json()

    named = published.keys() - {"one_time_prekeys_left"}
    assert named == bundle.keys() - {"one_time_prekey", "issued_at"}
    assert all(published[name] == KEYS[name] for name in named)


async def test_keys_with_a_signature_that_does_not_fit_are_refused(
    browser,
    register,
) -> None:
    async with browser() as client:
        await register(client, "alice")
        await client.post("/encryption/keys", json = KEYS)
        before = (await client.get("/encryption/keys")).json()

        forged = {**KEYS, "identity_key_ed25519": Signer().public_key}
        refused = await client.post("/encryption/keys", json = forged)
        after = (await client.get("/encryption/keys")).json()

    assert refused.status_code == 400
    assert after == before


async def test_an_oversized_key_upload_is_refused(browser, register) -> None:
    async with browser() as client:
        await register(client, "alice")
        too_many = {**KEYS, "one_time_prekeys": [str(n) for n in range(1000)]}
        too_long = {**KEYS, "identity_key": "k" * 65}

        assert (
            await client.post("/encryption/keys",
                              json = too_many)
        ).status_code == 422
        assert (
            await client.post("/encryption/keys",
                              json = too_long)
        ).status_code == 422


async def test_opening_a_conversation_needs_only_the_other_user(
    browser,
    register,
) -> None:
    async with browser() as alice, browser() as bob:
        await register(alice, "alice")
        other = await register(bob, "bob")

        created = await alice.post("/rooms", json = {"participant_id": other["id"]})
        listed = (await bob.get("/rooms")).json()["rooms"]

    assert created.status_code == 201
    assert [room["id"] for room in listed] == [created.json()["id"]]
    for room in (created.json(), *listed):
        names = {(who["username"], who["display_name"]) for who in room["participants"]}
        assert names == {("alice", "Alice"), ("bob", "Bob")}


async def test_the_same_two_people_share_one_conversation(browser, register) -> None:
    async with browser() as alice, browser() as bob:
        first_user = await register(alice, "alice")
        second_user = await register(bob, "bob")

        opened = await alice.post(
            "/rooms",
            json = {"participant_id": second_user["id"]}
        )
        reopened = await bob.post("/rooms", json = {"participant_id": first_user["id"]})

    assert opened.json()["id"] == reopened.json()["id"]


async def test_outsiders_cannot_tell_a_real_room_from_a_made_up_one(
    browser,
    register,
) -> None:
    async with browser() as alice, browser() as bob, browser() as mallory:
        await register(alice, "alice")
        other = await register(bob, "bob")
        await register(mallory, "mallory")
        room = (await alice.post("/rooms",
                                 json = {"participant_id": other["id"]})).json()["id"]

        answers = {
            (method,
             path): await mallory.request(method,
                                          path)
            for method, path in (
                ("GET", f"/rooms/{room}"),
                ("GET", f"/rooms/{room}/messages"),
                ("DELETE", f"/rooms/{room}"),
                ("GET", "/rooms/rooms:made-up"),)
        }

    assert {answer.status_code for answer in answers.values()} == {404}
    assert len({answer.text for answer in answers.values()}) == 1


async def test_only_the_owner_can_delete_a_conversation(browser, register) -> None:
    async with browser() as alice, browser() as bob:
        await register(alice, "alice")
        other = await register(bob, "bob")
        room = (await alice.post("/rooms",
                                 json = {"participant_id": other["id"]})).json()["id"]

        assert (await bob.delete(f"/rooms/{room}")).status_code == 403
        assert (await alice.delete(f"/rooms/{room}")).status_code == 204
        assert (await bob.get("/rooms")).json()["rooms"] == []


@pytest.mark.parametrize("query", ["%%", "__", "a_i"])
async def test_search_wildcards_are_taken_literally(
    browser,
    register,
    query: str,
) -> None:
    async with browser() as alice, browser() as bob:
        await register(alice, "alice")
        await register(bob, "bob")
        found = await bob.post("/auth/users/search", json = {"query": query})

    assert found.json()["users"] == []


async def test_search_finds_neither_yourself_nor_deactivated_accounts(
    browser,
    register,
    sessions: async_sessionmaker[AsyncSession],
) -> None:
    async with browser() as alice, browser() as others:
        await register(alice, "alice")
        await register(others, "alina")
        await _deactivate(sessions, await register(others, "alistair"))

        found = await alice.post("/auth/users/search", json = {"query": "ali"})

    assert [user["username"] for user in found.json()["users"]] == ["alina"]


@pytest.mark.parametrize(
    ("method",
     "path",
     "body",
     "limit"),
    [
        (
            "POST",
            "/auth/register/begin",
            {
                "username": "bob",
                "display_name": "Bob"
            },
            RATE_LIMIT_REGISTER_BEGIN,
        ),
        (
            "POST",
            "/auth/register/complete",
            {
                "username": "bob",
                "credential": {}
            },
            RATE_LIMIT_AUTH_COMPLETE,
        ),
        ("POST",
         "/auth/authenticate/begin",
         {},
         RATE_LIMIT_AUTH_BEGIN),
        (
            "POST",
            "/auth/authenticate/complete",
            {
                "credential": {}
            },
            RATE_LIMIT_AUTH_COMPLETE,
        ),
        ("POST",
         "/auth/users/search",
         {
             "query": "bob"
         },
         RATE_LIMIT_USER_SEARCH),
        (
            "GET",
            f"/encryption/prekey-bundle/{uuid4()}",
            None,
            RATE_LIMIT_PREKEY_BUNDLE,
        ),
    ],
)
async def test_an_address_that_asks_too_often_is_refused_and_others_are_not(
    app: FastAPI,
    browser,
    register,
    method: str,
    path: str,
    body: dict[str,
               Any] | None,
    limit: str,
) -> None:
    allowed = int(limit.partition("/")[0])
    async with browser() as eager, AsyncClient(
        transport = ASGITransport(app = app,
                                  client = ("192.0.2.7", 40000)),
        base_url = settings.RP_ORIGIN,
    ) as elsewhere:
        await register(eager, "alice")
        elsewhere.cookies = eager.cookies

        answers = [
            (await eager.request(method,
                                 path,
                                 json = body)).status_code for _ in range(allowed + 1)
        ]
        other = await elsewhere.request(method, path, json = body)

    assert 429 not in answers[: allowed]
    assert answers[-1] == 429
    assert other.status_code == answers[0]


async def test_the_details_of_a_database_error_stay_on_the_server(
    browser,
    register,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def fail(user_id: str) -> None:
        raise DatabaseError("table rooms at surrealdb:8000 is locked")

    monkeypatch.setattr("app.api.rooms.surreal_db.get_rooms_for_user", fail)
    async with browser() as client:
        await register(client, "alice")
        failed = await client.get("/rooms")

    assert failed.status_code == 500
    assert failed.json() == {"detail": "Internal server error"}


@pytest.mark.parametrize("path", ["/openapi.json", "/docs", "/redoc"])
@pytest.mark.parametrize(
    ("environment",
     "status"),
    [("production",
      404),
     ("testing",
      404),
     ("development",
      200)],
)
async def test_only_development_describes_the_api_to_visitors(
    monkeypatch: pytest.MonkeyPatch,
    environment: str,
    status: int,
    path: str,
) -> None:
    monkeypatch.setattr(settings, "ENV", environment)
    async with AsyncClient(
            transport = ASGITransport(app = create_app()),
            base_url = settings.RP_ORIGIN,
    ) as visitor:
        assert (await visitor.get(path)).status_code == status


async def test_health_fails_while_a_database_is_down(
    browser,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def answer(alive: bool) -> bool:
        return alive

    monkeypatch.setattr("app.factory.is_database_healthy", lambda: answer(True))
    async with browser() as client:
        assert (await client.get("/health")).status_code == 200

        monkeypatch.setattr(
            "app.factory.surreal_db.is_healthy",
            lambda: answer(False),
        )
        failing = await client.get("/health")

    assert failing.status_code == 503
    assert json.loads(failing.text)["services"]["surrealdb"] is False
