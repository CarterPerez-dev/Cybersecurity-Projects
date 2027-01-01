"""
©AngelaMos | 2026
test_surreal_manager.py

Tests for the queries of SurrealDBManager and for its message feed

The queries run on the engine that is built into the SDK, or on a server if
SURREAL_URL names one. The built-in engine has no live queries, so the feed reads
from a scripted connection.

Tests:
  A failed statement raises an error and is not mistaken for an empty result
  A room is created with both seats or not at all, and only once for two people
  The history has no gaps or repeats between two pages
  A message that is sent again is stored once
  Only the recipient can mark a message as read, and only once
  Deleting a room takes its messages and seats with it
  The feed replays what it missed, and ends when the connection drops

Connects to:
  surreal_manager.py - the class under test
  conftest.py - surreal, which opens an empty database for each test
"""

import asyncio
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest

from app.core.enums import PresenceStatus
from app.core.exceptions import DatabaseError
from app.core.surreal_manager import SurrealDBManager, surreal_db
from app.schemas.surreal import MessageResponse
from app.schemas.websocket import SendMessageWS


pytestmark = pytest.mark.usefixtures("surreal")

ALICE, BOB, CAROL, MALLORY = (str(uuid4()) for _ in range(4))


async def _message(
    room_id: str,
    sender: str,
    recipient: str,
    temp_id: str | None = None,
) -> MessageResponse:
    """
    Store a message in a room
    """
    return await surreal_db.create_message(
        sender,
        "sender",
        SendMessageWS(
            sender_identity = "ik",
            recipient_id = UUID(recipient),
            recipient_identity = "ik",
            room_id = room_id,
            ciphertext = "c2VjcmV0",
            nonce = "bm9uY2U",
            header = "{}",
            temp_id = temp_id or uuid4().hex,
        ),
    )


async def test_a_failed_statement_raises_instead_of_looking_empty() -> None:
    with pytest.raises(DatabaseError, match = "statement failed"):
        await surreal_db._query("RETURN 1; THROW 'broken'; RETURN 2")


async def test_only_seated_users_are_participants() -> None:
    room = await surreal_db.create_room(ALICE, BOB)

    assert await surreal_db.is_room_participant(room.id, ALICE)
    assert await surreal_db.is_room_participant(room.id, BOB)
    assert not await surreal_db.is_room_participant(room.id, MALLORY)
    assert not await surreal_db.is_room_participant("rooms:other", ALICE)


async def test_a_room_is_not_created_when_seating_fails() -> None:
    with pytest.raises(DatabaseError):
        await surreal_db.create_room(ALICE, ALICE)

    assert await surreal_db._query("SELECT * FROM rooms") == []


async def test_two_users_find_the_room_they_share() -> None:
    shared = await surreal_db.create_room(ALICE, BOB)
    await surreal_db.create_room(ALICE, CAROL)

    found = await surreal_db.find_direct_room(BOB, ALICE)

    assert found is not None
    assert found.id == shared.id
    assert await surreal_db.find_direct_room(BOB, CAROL) is None


async def test_two_users_opening_a_room_at_once_get_the_same_one() -> None:
    opened = await asyncio.gather(
        surreal_db.open_direct_room(ALICE,
                                    BOB),
        surreal_db.open_direct_room(BOB,
                                    ALICE),
    )

    assert len({room.id for room, _ in opened}) == 1
    assert sorted(is_new for _, is_new in opened) == [False, True]
    assert len(await surreal_db.get_rooms_for_user(ALICE)) == 1


async def test_history_pages_backwards_without_gaps_or_repeats() -> None:
    room = await surreal_db.create_room(ALICE, BOB)
    sent = [(await _message(room.id, ALICE, BOB)).id for _ in range(5)]

    newest = await surreal_db.get_room_messages(room.id, limit = 2)
    older = await surreal_db.get_room_messages(
        room.id,
        limit = 10,
        before = newest[-1].created_at,
    )

    assert [message.id for message in (*newest, *older)] == sent[::-1]


async def test_repeating_an_attempt_stores_the_message_once() -> None:
    room = await surreal_db.create_room(ALICE, BOB)
    first = await _message(room.id, ALICE, BOB, temp_id = "temp-1")
    repeated = await _message(room.id, ALICE, BOB, temp_id = "temp-1")
    from_bob = await _message(room.id, BOB, ALICE, temp_id = "temp-1")

    stored = await surreal_db.get_room_messages(room.id)

    assert repeated.id == first.id
    assert [message.id for message in stored] == [from_bob.id, first.id]
    assert stored[-1].temp_id == "temp-1"


async def test_nothing_is_kept_about_a_message_beyond_what_delivers_it() -> None:
    room = await surreal_db.create_room(ALICE, BOB)
    await _message(room.id, ALICE, BOB)

    [record] = await surreal_db._query("SELECT * FROM messages")

    assert set(record) == set(MessageResponse.model_fields) - {"read_at"}


async def test_a_new_message_moves_its_room_to_the_top() -> None:
    first = await surreal_db.create_room(ALICE, BOB)
    second = await surreal_db.create_room(ALICE, CAROL)
    await _message(first.id, BOB, ALICE)

    rooms = await surreal_db.get_rooms_for_user(ALICE)

    assert [room.id for room in rooms] == [first.id, second.id]


async def test_only_the_recipient_can_mark_a_message_read_and_only_once() -> None:
    room = await surreal_db.create_room(ALICE, BOB)
    message = await _message(room.id, ALICE, BOB)

    assert await surreal_db.mark_read(message.id, ALICE) is None
    assert await surreal_db.mark_read(message.id, MALLORY) is None
    assert await surreal_db.get_unread_counts(BOB) == {room.id: 1}

    read = await surreal_db.mark_read(message.id, BOB)

    assert read is not None
    assert read.read_at is not None
    assert await surreal_db.mark_read(message.id, BOB) is None
    assert await surreal_db.get_unread_counts(BOB) == {}


async def test_deleting_a_room_takes_everything_in_it() -> None:
    room = await surreal_db.create_room(ALICE, BOB)
    kept = await surreal_db.create_room(ALICE, CAROL)
    await _message(room.id, ALICE, BOB)
    await _message(kept.id, ALICE, CAROL)

    await surreal_db.delete_room(room.id)

    assert not await surreal_db.is_room_participant(room.id, ALICE)
    assert await surreal_db.get_room_messages(room.id) == []
    assert len(await surreal_db.get_room_messages(kept.id)) == 1


async def test_presence_is_stored_the_first_time_and_cleared_on_restart() -> None:
    await surreal_db.create_room(ALICE, BOB)
    await surreal_db.set_presence(ALICE, PresenceStatus.ONLINE)
    assert await surreal_db.get_contact_ids(BOB) == {ALICE}

    before = await surreal_db.get_presence({ALICE})
    await surreal_db.clear_presence()
    after = await surreal_db.get_presence({ALICE})

    assert [presence.status for presence in before] == [PresenceStatus.ONLINE]
    assert [presence.status for presence in after] == [PresenceStatus.OFFLINE]


class ScriptedConnection:
    """
    An SDK connection whose live feed and reader task a test controls
    """
    def __init__(self, stored: list[dict[str, Any]]) -> None:
        self.stored = stored
        self.live: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self.recv_task = asyncio.ensure_future(asyncio.Event().wait())

    async def query_raw(self, sql: str, params: dict[str, Any]) -> dict[str, Any]:
        """
        Answer a live query with an id, and any other with the stored rows
        """
        result: Any = self.stored
        if "LIVE" in sql:
            result = "live-id"
        return {"result": [{"status": "OK", "result": result}]}

    async def subscribe_live(self, live_id: str) -> AsyncGenerator[dict[str, Any]]:
        """
        The feed, which yields whatever a test puts into live
        """
        async def _stream() -> AsyncGenerator[dict[str, Any]]:
            while True:
                yield await self.live.get()

        return _stream()


def _row(number: int) -> dict[str, Any]:
    """
    A message record that is dated number seconds from now
    """
    return {
        "id": f"messages:m{number}",
        "temp_id": f"temp-{number}",
        "room_id": "rooms:r1",
        "sender_id": ALICE,
        "recipient_id": BOB,
        "ciphertext": "x",
        "nonce": "x",
        "header": "{}",
        "sender_username": "alice",
        "created_at": (datetime.now(UTC) + timedelta(seconds = number)).isoformat(),
    }


async def test_the_feed_replays_what_was_stored_while_it_was_down() -> None:
    manager = SurrealDBManager()
    connection = ScriptedConnection(stored = [_row(1), _row(2)])
    manager.db = connection
    connection.live.put_nowait(_row(3))

    feed = manager.new_messages(since = datetime.now(UTC))
    received = [(await anext(feed)).id for _ in range(3)]

    assert received == ["messages:m1", "messages:m2", "messages:m3"]


async def test_the_feed_ends_when_the_connection_drops() -> None:
    manager = SurrealDBManager()
    connection = ScriptedConnection(stored = [])
    manager.db = connection
    feed = manager.new_messages()
    waiting = asyncio.ensure_future(anext(feed))
    await asyncio.sleep(0)

    connection.recv_task.cancel()

    with pytest.raises(DatabaseError, match = "connection lost"):
        await asyncio.wait_for(waiting, timeout = 1)
    assert not manager.is_connected


async def test_a_dead_connection_is_replaced_before_the_next_query() -> None:
    manager = SurrealDBManager()
    finished = asyncio.ensure_future(asyncio.sleep(0))
    await finished
    manager.db = SimpleNamespace(recv_task = finished)

    assert await manager.is_healthy()
    assert manager.is_connected
    await manager.disconnect()
