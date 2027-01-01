"""
©AngelaMos | 2026
test_websocket.py

Tests for the WebSocket endpoint and the delivery of messages

A Tab is a scripted socket that the real endpoint serves. It stands for one tab
of a browser, and a test can make it stop reading or never stop talking.

Tests:
  A page of another site, a forged session and one tab too many are turned away
  A refused message is reported with its temp_id and never stored
  Typing, presence and read receipts reach the right people
  A client that reads too slowly is dropped, and one that never stops talking is
    slowed down
  The feed delivers a message once, also after a lost connection
  Signing out and deactivating an account close the sockets

Connects to:
  websocket.py (api) - the endpoint under test
  websocket_service.py, websocket_manager.py, message_service.py - tested with it
  conftest.py - signed-in users and the databases
"""

import asyncio
import contextlib
import json
from collections.abc import AsyncGenerator, Awaitable, Callable
from datetime import UTC, datetime
from typing import Any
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
    WS_CLOSE_UNAUTHENTICATED,
    WS_MAX_CONNECTIONS_PER_USER,
    settings,
)
from app.core import websocket_manager
from app.core.exceptions import DatabaseError
from app.core.surreal_manager import surreal_db
from app.core.websocket_manager import connection_manager
from app.models.User import User
from app.schemas.surreal import MessageResponse
from app.services import message_service as delivery
from app.services.message_service import message_service
from tests.conftest import KEYS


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

    assert [tab.close_code for tab in tabs[:-1]] == [None] * (len(tabs) - 1)
    assert tabs[-1].of_type("error")[0]["error_code"] == "max_connections"
    assert tabs[-1].close_code is not None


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
