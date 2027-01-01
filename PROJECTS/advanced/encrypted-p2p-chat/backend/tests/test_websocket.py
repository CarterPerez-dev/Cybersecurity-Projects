"""
©AngelaMos | 2026
test_websocket.py

Tests for the WebSocket endpoint and the delivery of messages

A Tab is a scripted socket that the real endpoint serves. It stands for one tab
of a browser, and a test can make it stop reading or never stop talking.

Tests:
  A page of another site, a forged session and one tab too many are turned away
  While a database is away, a new socket is asked to come back, and an open one
    stays open
  A refused message is reported with its temp_id and never stored
  So is one that comes during an outage, and it can be sent again afterwards. Those
    that wait behind it are refused before anything is asked, whichever database is
    away, and do not count as sent. Typing goes on if only PostgreSQL is away
  A stored message that its sender sends again is confirmed again, nothing else
  Typing, presence and read receipts reach the right people
  Presence that nobody heard of during an outage is told with the next ping
  A client that reads too slowly is dropped, and one that never stops talking is
    slowed down
  The feed delivers a message once, also after a lost connection
  Signing out and deactivating an account close the sockets

Connects to:
  websocket.py (api) - the endpoint under test
  websocket_service.py, websocket_manager.py - tested with it
  message_service.py, presence_service.py - tested with it as well
  conftest.py - signed-in users and the databases
  outages.py - takes a database away
"""

import asyncio
import contextlib
import json
from collections.abc import AsyncGenerator, Awaitable, Callable, Iterable
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID

import pytest
import pytest_asyncio
from fastapi import WebSocketDisconnect
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.api.websocket import websocket_endpoint
from app.config import (
    ENCRYPTED_CONTENT_MAX_LENGTH,
    SESSION_COOKIE_NAME,
    WS_CLOSE_FORBIDDEN_ORIGIN,
    WS_CLOSE_TRY_AGAIN_LATER,
    WS_CLOSE_UNAUTHENTICATED,
    WS_MAX_CONNECTIONS_PER_USER,
    settings,
)
from app.core import outage, surreal_manager, websocket_manager
from app.core.enums import PresenceStatus
from app.core.exceptions import DatabaseError, DatabaseUnavailableError
from app.core.surreal_manager import surreal_db
from app.core.websocket_manager import connection_manager
from app.models.User import User
from app.schemas.surreal import MessageResponse, PresenceResponse, RoomParticipant
from app.services import message_service as delivery
from app.services.message_service import message_service
from app.services.presence_service import presence_service
from tests.conftest import KEYS
from tests.outages import (
    A_MOMENT,
    LONGER_THAN_ANY_TEST,
    WAYS_TO_BE_AWAY,
    database_away,
    forget_pauses,
    no_answer,
)


class Tab:
    """
    One browser tab's socket, driven through the real endpoint
    """
    def __init__(self, token: str = "", origin: str | None = None) -> None:
        self.headers = {"origin": origin or settings.RP_ORIGIN}
        self.cookies = {SESSION_COOKIE_NAME: token}
        self.accepted = False
        self.close_code: int | None = None
        self.received: list[dict[str, Any]] = []
        self.is_reading = asyncio.Event()
        self.is_reading.set()
        self._outgoing: asyncio.Queue[str | None] = asyncio.Queue()
        self._is_idle = asyncio.Event()
        self.serving = asyncio.create_task(websocket_endpoint(self))

    async def accept(self) -> None:
        self.accepted = True

    async def close(self, code: int = 1000, reason: str = "") -> None:
        """
        Close the socket from either end, which waits until the tab is reading
        """
        await self.is_reading.wait()
        self.close_code = code
        self.hand_over(None)

    def hand_over(self, text: str | None) -> None:
        """
        Queue what the endpoint receives next, where None ends the connection
        """
        self._is_idle.clear()
        self._outgoing.put_nowait(text)

    async def send_json(self, message: dict[str, Any]) -> None:
        """
        Take a message from the endpoint, which waits until the tab is reading
        """
        await self.is_reading.wait()
        if self.close_code is not None:
            raise RuntimeError("socket is closed")
        self.received.append(message)

    async def receive_text(self) -> str:
        """
        Give the endpoint the next message of this tab
        """
        if self._outgoing.empty():
            self._is_idle.set()
        text = await self._outgoing.get()
        if text is None:
            raise WebSocketDisconnect()
        return text

    async def send(self, message: Any) -> None:
        """
        Send a message from the tab and wait until it was dealt with
        """
        self.hand_over(message if isinstance(message, str) else json.dumps(message))
        await self.settle()

    async def hide(self) -> None:
        """
        Report that nobody is looking at the tab any more
        """
        self.hand_over(json.dumps({"type": "presence", "status": "away"}))

    async def settle(self) -> None:
        """
        Wait until the endpoint has dealt with everything this tab sent
        or has ended, then let the other sockets catch up
        """
        idle = asyncio.create_task(self._is_idle.wait())
        await asyncio.wait(
            {idle,
             self.serving},
            timeout = 5,
            return_when = asyncio.FIRST_COMPLETED,
        )
        idle.cancel()
        await asyncio.sleep(0.02)

    def of_type(self, kind: str) -> list[dict[str, Any]]:
        return [message for message in self.received if message["type"] == kind]


async def eventually(happened: Callable[[], Any]) -> None:
    """
    Wait for something the server does on a schedule of its own
    """
    async with asyncio.timeout(10):
        while not happened():
            await asyncio.sleep(0.01)


@pytest_asyncio.fixture
async def open_tab() -> AsyncGenerator[Callable[..., Awaitable[Tab]]]:
    """
    Connect tabs and close whatever a test left open
    """
    opened: list[Tab] = []

    async def _open(token: str = "", origin: str | None = None) -> Tab:
        tab = Tab(token, origin)
        opened.append(tab)
        await tab.settle()
        return tab

    yield _open
    for tab in opened:
        tab.is_reading.set()
        await tab.close()
        await asyncio.wait_for(tab.serving, timeout = 5)
    connection_manager.connections.clear()


@pytest_asyncio.fixture
async def pair(browser, register) -> AsyncGenerator[dict[str, Any]]:
    """
    Alice and Bob, signed in, with a conversation open between them
    """
    async with browser() as alice, browser() as bob:
        first = await register(alice, "alice")
        second = await register(bob, "bob")
        for client in (alice, bob):
            await client.post("/encryption/keys", json = KEYS)
        room = await alice.post("/rooms", json = {"participant_id": second["id"]})
        yield {
            "alice": alice,
            "bob": bob,
            "alice_id": first["id"],
            "bob_id": second["id"],
            "alice_token": alice.cookies[SESSION_COOKIE_NAME],
            "bob_token": bob.cookies[SESSION_COOKIE_NAME],
            "room": room.json()["id"],
        }


def _outgoing(pair: dict[str, Any], **changes: Any) -> dict[str, Any]:
    """
    A valid message from Alice to Bob, apart from the given changes
    """
    return {
        "type": "encrypted_message",
        "sender_identity": "ik",
        "recipient_id": pair["bob_id"],
        "recipient_identity": "ik",
        "room_id": pair["room"],
        "ciphertext": "c2VjcmV0",
        "nonce": "bm9uY2U",
        "header": "{}",
        "temp_id": "temp-1",
        **changes,
    }


async def test_a_page_on_another_site_cannot_open_a_socket(pair, open_tab) -> None:
    tab = await open_tab(pair["alice_token"], origin = "https://evil.example")

    assert not tab.accepted
    assert tab.close_code == WS_CLOSE_FORBIDDEN_ORIGIN


async def test_a_socket_without_a_session_is_closed_with_a_reason(
    pair,
    open_tab,
) -> None:
    tab = await open_tab("forged")

    assert tab.accepted
    assert tab.close_code == WS_CLOSE_UNAUTHENTICATED


@pytest.mark.parametrize("way", WAYS_TO_BE_AWAY)
@pytest.mark.parametrize("database", ["postgres", "redis"])
async def test_a_socket_is_sent_away_for_a_while_if_its_session_cannot_be_checked(
    pair,
    open_tab,
    database: str,
    way: str,
) -> None:
    async with database_away(database, way):
        tab = await open_tab(pair["alice_token"])

    assert tab.accepted
    assert tab.close_code == WS_CLOSE_TRY_AGAIN_LATER
    assert tab.serving.exception() is None


@pytest.mark.parametrize(
    ("database",
     "name"),
    [("postgres",
      "PostgreSQL"),
     ("redis",
      "Redis")],
)
async def test_an_open_socket_outlives_an_outage(
    pair,
    open_tab,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
    database: str,
    name: str,
) -> None:
    monkeypatch.setattr(websocket_manager, "WS_HEARTBEAT_INTERVAL", 0.01)
    alice = await open_tab(pair["alice_token"])

    async with database_away(database, "hangs"):
        await eventually(lambda: f"recheck a session: {name}" in caplog.text)
    before = len(alice.of_type("heartbeat"))

    await eventually(lambda: len(alice.of_type("heartbeat")) > before)
    assert alice.close_code is None


async def test_a_sent_message_is_stored_and_confirmed(pair, open_tab) -> None:
    tab = await open_tab(pair["alice_token"])

    await tab.send(_outgoing(pair))

    [confirmation] = tab.of_type("message_sent")
    [stored] = await surreal_db.get_room_messages(pair["room"])
    assert confirmation["temp_id"] == "temp-1"
    assert confirmation["message_id"] == stored.id
    assert stored.sender_username == "alice"


@pytest.mark.parametrize(
    ("changes",
     "code"),
    [
        ({
            "ciphertext": "x" * (ENCRYPTED_CONTENT_MAX_LENGTH + 1)
        },
         "invalid_message"),
        ({
            "recipient_id": "not-a-uuid"
        },
         "invalid_message"),
        ({
            "header": ""
        },
         "invalid_message"),
        ({
            "room_id": "rooms:elsewhere"
        },
         "not_a_member"),
        ({
            "recipient_identity": "a key bob has since replaced"
        },
         "stale_identity"),
        ({
            "sender_identity": "a key alice has since replaced"
        },
         "replaced_identity"),
        ({
            "type": "nonsense"
        },
         "unknown_type"),
    ],
)
async def test_a_refused_message_is_reported_and_never_stored(
    pair,
    open_tab,
    changes: dict[str,
                  Any],
    code: str,
) -> None:
    tab = await open_tab(pair["alice_token"])

    await tab.send(_outgoing(pair, **changes))

    [error] = tab.of_type("error")
    assert error["error_code"] == code
    assert error["details"] == {"temp_id": "temp-1"}
    assert await surreal_db.get_room_messages(pair["room"]) == []


async def test_a_message_cannot_be_aimed_at_someone_outside_the_room(
    pair,
    open_tab,
    browser,
    register,
) -> None:
    async with browser() as client:
        outsider = await register(client, "mallory")
    tab = await open_tab(pair["alice_token"])

    await tab.send(_outgoing(pair, recipient_id = outsider["id"]))

    [error] = tab.of_type("error")
    assert error["error_code"] == "not_a_member"
    assert await surreal_db.get_room_messages(pair["room"]) == []


async def test_a_storage_failure_is_reported_to_the_sender(
    pair,
    open_tab,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def fail(*message: object) -> None:
        raise DatabaseError("down")

    monkeypatch.setattr(surreal_db, "create_message", fail)
    tab = await open_tab(pair["alice_token"])

    await tab.send(_outgoing(pair))

    [error] = tab.of_type("error")
    assert error["details"] == {"temp_id": "temp-1"}
    assert "down" not in error["error_message"]


@pytest.mark.parametrize("way", WAYS_TO_BE_AWAY)
@pytest.mark.parametrize("database", ["postgres", "surrealdb"])
async def test_a_message_sent_while_a_database_is_away_can_be_sent_again(
    pair,
    open_tab,
    caplog: pytest.LogCaptureFixture,
    database: str,
    way: str,
) -> None:
    tab = await open_tab(pair["alice_token"])

    async with database_away(database, way):
        await tab.send(_outgoing(pair))
    [error] = tab.of_type("error")
    assert error["error_message"] == DatabaseUnavailableError.public_message
    assert error["details"] == {"temp_id": "temp-1"}
    assert not any(record.exc_info for record in caplog.records)

    await tab.send(_outgoing(pair))
    [stored] = await surreal_db.get_room_messages(pair["room"])
    [confirmation] = tab.of_type("message_sent")
    assert confirmation["message_id"] == stored.id


@pytest.fixture
def looked_up(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """
    The temp ids that were looked up, which is the first question of every message
    """
    temp_ids: list[str] = []
    confirm_again = message_service.confirm_again

    async def take_note(sender_id: UUID, temp_id: str) -> bool:
        temp_ids.append(temp_id)
        return await confirm_again(sender_id, temp_id)

    monkeypatch.setattr(message_service, "confirm_again", take_note)
    return temp_ids


async def _send_at_once(tab: Tab, pair: dict[str, Any], temp_ids: list[str]) -> None:
    """
    Send several messages in a row, and wait until all of them were refused
    """
    for temp_id in temp_ids:
        tab.hand_over(json.dumps(_outgoing(pair, temp_id = temp_id)))
    await eventually(lambda: len(tab.of_type("error")) == len(temp_ids))

    assert [
        (error["error_message"],
         error["details"]["temp_id"]) for error in tab.of_type("error")
    ] == [(DatabaseUnavailableError.public_message,
           temp_id) for temp_id in temp_ids]


@pytest.mark.parametrize(
    ("pause",
     "asked"),
    [(LONGER_THAN_ANY_TEST,
      1),
     (0.0,
      3)],
)
@pytest.mark.parametrize(
    ("database",
     "name"),
    [("postgres",
      "PostgreSQL"),
     ("surrealdb",
      "SurrealDB")],
)
async def test_messages_that_wait_behind_an_outage_are_refused_without_a_question(
    pair,
    open_tab,
    looked_up: list[str],
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
    database: str,
    name: str,
    pause: float,
    asked: int,
) -> None:
    monkeypatch.setattr(outage, "DATABASE_PAUSE_SECONDS", pause)
    temp_ids = ["temp-1", "temp-2", "temp-3"]
    tab = await open_tab(pair["alice_token"])

    async with database_away(database, "hangs"):
        await _send_at_once(tab, pair, temp_ids)

    assert looked_up == temp_ids[: asked]
    report = f"Failed on a message from {pair['alice_id']}: {name}"
    assert caplog.text.count(report) == 3


async def test_messages_that_wait_behind_one_that_took_too_long_are_refused_as_well(
    pair,
    open_tab,
    looked_up: list[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tab = await open_tab(pair["alice_token"])
    monkeypatch.setattr(outage, "DATABASE_PAUSE_SECONDS", LONGER_THAN_ANY_TEST)
    monkeypatch.setattr(outage, "DATABASE_REQUEST_TIMEOUT_SECONDS", A_MOMENT)
    monkeypatch.setattr(surreal_db, "get_participants", no_answer)

    await _send_at_once(tab, pair, ["temp-1", "temp-2", "temp-3"])

    assert looked_up == ["temp-1"]


async def test_what_does_not_need_postgres_goes_on_while_messages_are_refused(
    pair,
    open_tab,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(outage, "DATABASE_PAUSE_SECONDS", LONGER_THAN_ANY_TEST)
    alice = await open_tab(pair["alice_token"])
    bob = await open_tab(pair["bob_token"])

    async with database_away("postgres", "hangs"):
        await _send_at_once(alice, pair, ["temp-1", "temp-2"])
        await alice.send({"type": "typing", "room_id": pair["room"], "is_typing": True})

    assert len(bob.of_type("typing")) == 1


async def test_an_outage_uses_up_no_more_of_the_limit_than_what_was_asked(
    pair,
    open_tab,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "RATE_LIMIT_MESSAGES_PER_MINUTE", 2)
    monkeypatch.setattr(outage, "DATABASE_PAUSE_SECONDS", LONGER_THAN_ANY_TEST)
    tab = await open_tab(pair["alice_token"])
    async with database_away("postgres", "hangs"):
        await _send_at_once(tab, pair, ["temp-1", "temp-2", "temp-3"])

    await tab.send(_outgoing(pair, temp_id = "temp-1"))

    assert [sent["temp_id"] for sent in tab.of_type("message_sent")] == ["temp-1"]


async def test_a_message_that_was_stored_without_an_answer_is_stored_once(
    pair,
    open_tab,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tab = await open_tab(pair["alice_token"])
    run = surreal_db._run

    async def lose_the_answer(db: Any, sql: str, params: dict[str, Any]) -> Any:
        result = await run(db, sql, params)
        if sql == surreal_manager.CREATE_MESSAGE:
            raise DatabaseUnavailableError("the answer got lost")
        return result

    with monkeypatch.context() as patch:
        patch.setattr(surreal_db, "_run", lose_the_answer)
        forget_pauses(patch)
        await tab.send(_outgoing(pair))
    assert len(tab.of_type("error")) == 1
    assert tab.of_type("message_sent") == []

    await tab.send(_outgoing(pair))
    [stored] = await surreal_db.get_room_messages(pair["room"])
    [confirmation] = tab.of_type("message_sent")
    assert confirmation["message_id"] == stored.id


async def test_sending_too_fast_is_refused_out_loud(
    pair,
    open_tab,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "RATE_LIMIT_MESSAGES_PER_MINUTE", 2)
    tab = await open_tab(pair["alice_token"])

    for number in range(3):
        await tab.send(_outgoing(pair, temp_id = f"temp-{number}"))

    assert len(tab.of_type("message_sent")) == 2
    [error] = tab.of_type("error")
    assert (error["error_code"],
            error["details"]["temp_id"]) == (
                "rate_limited",
                "temp-2",
            )


async def test_a_stored_message_that_is_sent_again_is_only_confirmed_again(
    pair,
    open_tab,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "RATE_LIMIT_MESSAGES_PER_MINUTE", 1)
    before = await open_tab(pair["alice_token"])
    await before.send(_outgoing(pair))
    await before.close()
    await pair["bob"].post("/encryption/keys", json = {**KEYS, "identity_key": "new"})

    after = await open_tab(pair["alice_token"])
    await after.send(_outgoing(pair))

    [stored] = await surreal_db.get_room_messages(pair["room"])
    [confirmation] = after.of_type("message_sent")
    assert confirmation["temp_id"] == "temp-1"
    assert confirmation["message_id"] == stored.id
    assert after.of_type("error") == []


async def test_a_temp_id_only_counts_for_the_person_who_sent_it(
    pair,
    open_tab,
) -> None:
    alice = await open_tab(pair["alice_token"])
    bob = await open_tab(pair["bob_token"])
    await alice.send(_outgoing(pair))

    await bob.send(_outgoing(pair, recipient_id = pair["alice_id"]))

    from_bob, from_alice = await surreal_db.get_room_messages(pair["room"])
    [confirmation] = bob.of_type("message_sent")
    assert from_alice.sender_id == pair["alice_id"]
    assert from_bob.sender_id == pair["bob_id"]
    assert confirmation["message_id"] == from_bob.id


@pytest.mark.parametrize("garbage", ["not json", "[]", "null", '"text"', "{}"])
async def test_garbage_does_not_kill_the_connection(
    pair,
    open_tab,
    garbage: str,
) -> None:
    tab = await open_tab(pair["alice_token"])

    await tab.send(garbage)
    await tab.send(_outgoing(pair))

    assert len(tab.of_type("error")) == 1
    assert len(tab.of_type("message_sent")) == 1


async def test_typing_reaches_the_other_person_with_a_name(pair, open_tab) -> None:
    alice = await open_tab(pair["alice_token"])
    bob = await open_tab(pair["bob_token"])

    await alice.send({"type": "typing", "room_id": pair["room"], "is_typing": True})

    [typing] = bob.of_type("typing")
    assert (typing["username"], typing["is_typing"]) == ("alice", True)
    assert alice.of_type("typing") == []


async def test_contacts_learn_when_someone_arrives_and_leaves(
    pair,
    open_tab,
) -> None:
    alice = await open_tab(pair["alice_token"])
    first = await open_tab(pair["bob_token"])
    second = await open_tab(pair["bob_token"])
    await first.close()
    await first.settle()
    still_online = [update["status"] for update in alice.of_type("presence")]
    await second.close()
    await second.settle()

    assert "offline" not in still_online[1 :]
    assert [update["user_id"]
            for update in alice.of_type("presence")][-1] == pair["bob_id"]
    assert alice.of_type("presence")[-1]["status"] == "offline"


async def test_someone_is_only_away_when_all_their_tabs_are_hidden(
    pair,
    open_tab,
) -> None:
    alice = await open_tab(pair["alice_token"])
    first = await open_tab(pair["bob_token"])
    second = await open_tab(pair["bob_token"])

    def seen_by_alice() -> str:
        return alice.of_type("presence")[-1]["status"]

    await first.send({"type": "presence", "status": "away"})
    assert seen_by_alice() == "online"
    await second.send({"type": "presence", "status": "away"})
    assert seen_by_alice() == "away"
    await second.send({"type": "presence", "status": "online"})
    assert seen_by_alice() == "online"

    await second.close()
    await second.settle()
    assert seen_by_alice() == "away"


async def test_somebody_who_closes_all_tabs_at_once_is_offline_afterwards(
    pair,
    open_tab,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    alice = await open_tab(pair["alice_token"])
    tabs = [await open_tab(pair["bob_token"]) for _ in range(2)]
    store = surreal_db.set_presence
    delays = iter([0.2])

    async def store_the_first_one_late(
        user_id: str,
        status: PresenceStatus,
    ) -> PresenceResponse:
        await asyncio.sleep(next(delays, 0))
        return await store(user_id, status)

    monkeypatch.setattr(surreal_db, "set_presence", store_the_first_one_late)
    for tab in tabs:
        await tab.close()
    await asyncio.wait_for(asyncio.gather(*(tab.serving for tab in tabs)), timeout = 5)
    await alice.settle()

    [stored] = await surreal_db.get_presence({pair["bob_id"]})
    assert alice.of_type("presence")[-1]["status"] == "offline"
    assert stored.status is PresenceStatus.OFFLINE


@pytest.fixture
def quick_pings(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    Sockets that are pinged all the time, and a pause that outlasts an outage
    """
    monkeypatch.setattr(websocket_manager, "WS_HEARTBEAT_INTERVAL", 0.01)
    monkeypatch.setattr(outage, "DATABASE_PAUSE_SECONDS", LONGER_THAN_ANY_TEST)


@pytest.mark.usefixtures("quick_pings")
@pytest.mark.parametrize(
    ("change",
     "status"),
    [(Tab.close,
      "offline"),
     (Tab.hide,
      "away")],
)
async def test_contacts_learn_after_an_outage_who_left_or_looked_away_in_it(
    pair,
    open_tab,
    change: Callable[[Tab],
                     Awaitable[None]],
    status: str,
) -> None:
    alice = await open_tab(pair["alice_token"])
    bob = await open_tab(pair["bob_token"])

    async with database_away("surrealdb", "hangs"):
        await change(bob)
        await bob.settle()
        pings = len(alice.of_type("heartbeat"))
        await eventually(lambda: len(alice.of_type("heartbeat")) > pings + 1)
    assert alice.of_type("presence")[-1]["status"] == "online"

    await eventually(lambda: alice.of_type("presence")[-1]["status"] == status)
    assert alice.of_type("presence")[-1]["user_id"] == pair["bob_id"]


async def test_somebody_who_comes_during_an_outage_learns_after_it_who_is_online(
    pair,
    open_tab,
) -> None:
    alice = await open_tab(pair["alice_token"])

    async with database_away("surrealdb", "hangs"):
        bob = await open_tab(pair["bob_token"])
    assert alice.of_type("presence") == bob.of_type("presence") == []

    await presence_service.catch_up()

    await eventually(lambda: alice.of_type("presence") and bob.of_type("presence"))
    for tab, contact in ((alice, "bob_id"), (bob, "alice_id")):
        presence = tab.of_type("presence")[-1]
        assert (presence["user_id"], presence["status"]) == (pair[contact], "online")


@pytest.mark.parametrize(
    ("error",
     "times"),
    [(DatabaseUnavailableError("away"),
      2),
     (DatabaseError("refused"),
      1)],
)
async def test_presence_is_only_announced_again_after_an_outage(
    pair,
    monkeypatch: pytest.MonkeyPatch,
    error: DatabaseError,
    times: int,
) -> None:
    store = AsyncMock(side_effect = error)
    monkeypatch.setattr(surreal_db, "set_presence", store)

    await presence_service.announce(UUID(pair["bob_id"]))
    await presence_service.catch_up()

    assert store.await_count == times


async def test_presence_is_not_forgotten_when_the_tab_that_catches_up_is_closed(
    pair,
    open_tab,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    alice = await open_tab(pair["alice_token"])
    with monkeypatch.context() as patch:
        patch.setattr(surreal_db, "set_presence", no_answer)
        for do_something in (
                presence_service.announce(UUID(pair["bob_id"])),
                presence_service.catch_up(),
        ):
            doing = asyncio.create_task(do_something)
            await asyncio.sleep(0)
            doing.cancel()
            await asyncio.wait([doing])
            assert doing.cancelled()
    assert alice.of_type("presence") == []

    await presence_service.catch_up()

    await eventually(lambda: alice.of_type("presence"))
    [presence] = alice.of_type("presence")
    assert (presence["user_id"], presence["status"]) == (pair["bob_id"], "offline")


async def test_a_client_that_stops_reading_delays_nobody_and_is_dropped(
    pair,
    open_tab,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(websocket_manager, "WS_SEND_TIMEOUT_SECONDS", 1)
    stalled = await open_tab(pair["bob_token"])
    reading = await open_tab(pair["bob_token"])
    alice = await open_tab(pair["alice_token"])
    stalled.is_reading.clear()

    await alice.send({"type": "typing", "room_id": pair["room"], "is_typing": True})

    sockets = connection_manager.connections[UUID(pair["bob_id"])]
    assert len(reading.of_type("typing")) == 1
    assert len(sockets) == 2

    await eventually(lambda: len(sockets) == 1)
    assert sockets[0].websocket is reading


async def test_a_client_that_reads_slower_than_it_is_written_to_is_dropped(
    pair,
    open_tab,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(websocket_manager, "WS_SEND_TIMEOUT_SECONDS", 0.4)
    slow = await open_tab(pair["bob_token"])
    alice = await open_tab(pair["alice_token"])
    deliver = slow.send_json

    async def read_slowly(message: dict[str, Any]) -> None:
        await asyncio.sleep(0.15)
        await deliver(message)

    monkeypatch.setattr(slow, "send_json", read_slowly)
    for number in range(10):
        await alice.send(
            {
                "type": "typing",
                "room_id": pair["room"],
                "is_typing": number % 2 == 0,
            }
        )

    await eventually(lambda: UUID(pair["bob_id"]) not in connection_manager.connections)
    assert 0 < len(slow.of_type("typing")) < 5


async def test_a_client_that_keeps_talking_is_slowed_down_and_still_heard(
    pair,
    open_tab,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(websocket_manager, "WS_BURST", 3)
    monkeypatch.setattr(websocket_manager, "WS_MESSAGES_PER_SECOND", 20.0)
    bob = await open_tab(pair["bob_token"])
    alice = await open_tab(pair["alice_token"])
    typing = json.dumps({"type": "typing", "room_id": pair["room"], "is_typing": True})

    started = asyncio.get_running_loop().time()
    for _ in range(9):
        alice.hand_over(typing)
    await alice.settle()

    assert asyncio.get_running_loop().time() - started > 0.25
    assert len(bob.of_type("typing")) == 9


async def test_someone_connecting_is_told_who_is_already_online(
    pair,
    open_tab,
) -> None:
    await open_tab(pair["alice_token"])
    bob = await open_tab(pair["bob_token"])

    assert [(p["user_id"],
             p["status"])
            for p in bob.of_type("presence")] == [(pair["alice_id"],
                                                   "online")]


async def test_a_read_receipt_reaches_the_sender_once(pair, open_tab) -> None:
    alice = await open_tab(pair["alice_token"])
    bob = await open_tab(pair["bob_token"])
    await alice.send(_outgoing(pair))
    message_id = alice.of_type("message_sent")[0]["message_id"]

    await alice.send({"type": "receipt", "message_id": message_id})
    assert alice.of_type("receipt") == []

    for _ in range(2):
        await bob.send({"type": "receipt", "message_id": message_id})

    [receipt] = alice.of_type("receipt")
    assert receipt["message_id"] == message_id
    assert receipt["room_id"] == pair["room"]
    assert receipt["user_id"] == pair["bob_id"]


async def _deliver_from(
    feed: Callable[[datetime],
                   AsyncGenerator[MessageResponse]],
    recipient: Tab,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Run the delivery loop on a scripted feed until it has nothing to do
    """
    monkeypatch.setattr(surreal_db, "new_messages", feed)
    monkeypatch.setattr(delivery, "SURREAL_RECONNECT_SECONDS", 0)
    running = asyncio.create_task(message_service.deliver_forever())
    await recipient.settle()
    running.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await running


async def test_the_feed_is_the_only_thing_that_delivers_a_message(
    pair,
    open_tab,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    alice = await open_tab(pair["alice_token"])
    bob = await open_tab(pair["bob_token"])
    await alice.send(_outgoing(pair))
    assert bob.of_type("encrypted_message") == []

    starts: list[datetime] = []
    stored = await surreal_db.get_room_messages(pair["room"])

    async def feed(since: datetime) -> AsyncGenerator[MessageResponse]:
        starts.append(since)
        if len(starts) == 1:
            raise DatabaseError("connection lost")
        for message in stored:
            yield message
        await asyncio.Event().wait()

    await _deliver_from(feed, bob, monkeypatch)

    [message] = bob.of_type("encrypted_message")
    assert message["ciphertext"] == "c2VjcmV0"
    assert message["message_id"] == stored[0].id
    assert alice.of_type("encrypted_message") == []
    assert starts[0] == starts[1]


async def test_a_message_that_surfaces_late_is_replayed_and_none_twice(
    pair,
    open_tab,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    alice = await open_tab(pair["alice_token"])
    bob = await open_tab(pair["bob_token"])
    for number in range(2):
        await alice.send(_outgoing(pair, temp_id = f"temp-{number}"))
    newest, overtaken = await surreal_db.get_room_messages(pair["room"])
    was_connected = False

    async def feed(since: datetime) -> AsyncGenerator[MessageResponse]:
        nonlocal was_connected
        if not was_connected:
            was_connected = True
            yield newest
            raise DatabaseError("connection lost")
        for message in (overtaken, newest):
            if message.created_at > since:
                yield message
        await asyncio.Event().wait()

    await _deliver_from(feed, bob, monkeypatch)

    assert [message["message_id"] for message in bob.of_type("encrypted_message")] == [
        newest.id,
        overtaken.id
    ]


async def test_signing_out_closes_the_sockets_of_that_session_only(
    pair,
    open_tab,
) -> None:
    alice = await open_tab(pair["alice_token"])
    bob = await open_tab(pair["bob_token"])

    await pair["alice"].post("/auth/logout")
    await alice.settle()

    assert alice.close_code == WS_CLOSE_UNAUTHENTICATED
    assert bob.close_code is None


async def test_a_deactivated_account_is_cut_off_mid_conversation(
    pair,
    open_tab,
    sessions: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(websocket_manager, "WS_HEARTBEAT_INTERVAL", 0.01)
    alice = await open_tab(pair["alice_token"])
    await eventually(lambda: alice.of_type("heartbeat"))

    async with sessions() as session:
        await session.exec(
            update(User).where(User.id == UUID(pair["alice_id"])
                               ).values(is_active = False)
        )
        await session.commit()

    await eventually(lambda: alice.close_code is not None)
    assert alice.close_code == WS_CLOSE_UNAUTHENTICATED


async def test_one_account_cannot_hold_unlimited_sockets(pair, open_tab) -> None:
    tabs = [
        await open_tab(pair["alice_token"])
        for _ in range(WS_MAX_CONNECTIONS_PER_USER + 1)
    ]

    [refusal] = tabs[-1].of_type("error")
    assert [tab.close_code for tab in tabs[:-1]] == [None] * (len(tabs) - 1)
    assert refusal["error_code"] == "max_connections"
    assert f"{WS_MAX_CONNECTIONS_PER_USER} open connections" in refusal["error_message"]
    assert tabs[-1].close_code is not None


async def test_a_socket_that_ends_makes_room_for_another_one(pair, open_tab) -> None:
    tabs = [
        await open_tab(pair["alice_token"]) for _ in range(WS_MAX_CONNECTIONS_PER_USER)
    ]
    await tabs[0].close()
    await tabs[0].settle()

    newcomer = await open_tab(pair["alice_token"])

    assert newcomer.close_code is None
    assert newcomer.of_type("error") == []


async def test_both_people_can_ask_for_what_they_have_not_read_yet(
    pair,
    open_tab,
) -> None:
    alice = await open_tab(pair["alice_token"])
    bob = await open_tab(pair["bob_token"])
    for number in range(3):
        await alice.send(_outgoing(pair, temp_id = f"temp-{number}"))
    oldest, *_, newest = [sent["message_id"] for sent in alice.of_type("message_sent")]
    await bob.send({"type": "receipt", "message_id": newest})

    history = f"/rooms/{pair['room']}/messages"
    first = (await pair["bob"].get(f"{history}?unread=true&limit=1")).json()
    rest = (
        await pair["bob"].get(
            history,
            params = {
                "unread": True,
                "before": first["messages"][0]["created_at"]
            },
        )
    ).json()
    for_alice = (await pair["alice"].get(f"{history}?unread=true")).json()

    assert [len(page["messages"]) for page in (first, rest, for_alice)] == [1, 1, 0]
    assert [page["has_more"] for page in (first, rest)] == [True, False]
    assert rest["messages"][0]["id"] == oldest


async def test_unread_messages_are_counted_until_they_are_read(
    pair,
    open_tab,
) -> None:
    alice = await open_tab(pair["alice_token"])
    bob = await open_tab(pair["bob_token"])
    await alice.send(_outgoing(pair))
    before = (await pair["bob"].get("/rooms")).json()["rooms"][0]["unread_count"]
    await bob.send(
        {
            "type": "receipt",
            "message_id": alice.of_type("message_sent")[0]["message_id"],
        }
    )
    after = (await pair["bob"].get("/rooms")).json()["rooms"][0]["unread_count"]

    assert (before, after) == (1, 0)
    assert (await
            surreal_db.get_room_messages(pair["room"]))[0].read_at <= datetime.now(UTC)


async def test_a_listed_room_counts_what_was_unread_at_its_date(
    pair,
    open_tab,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    alice = await open_tab(pair["alice_token"])
    await alice.send(_outgoing(pair))

    with monkeypatch.context() as patch:

        async def after_one_more_message(
            room_ids: Iterable[str],
        ) -> list[RoomParticipant]:
            patch.undo()
            await alice.send(_outgoing(pair, temp_id = "temp-2"))
            return await surreal_db.get_participants(room_ids)

        patch.setattr(surreal_db, "get_participants", after_one_more_message)
        [during] = (await pair["bob"].get("/rooms")).json()["rooms"]
    [after] = (await pair["bob"].get("/rooms")).json()["rooms"]

    first, second = (sent["created_at"] for sent in alice.of_type("message_sent"))
    assert (during["unread_count"], during["updated_at"]) == (1, first)
    assert (after["unread_count"], after["updated_at"]) == (2, second)
