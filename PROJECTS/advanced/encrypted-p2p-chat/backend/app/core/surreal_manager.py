"""
©AngelaMos | 2026
surreal_manager.py

The connection to SurrealDB, and every query for rooms, messages and presence

All requests share one connection, which is replaced when it was lost. Opening
it also creates the tables and indexes that are missing. Every statement is
checked, and a failed one raises a DatabaseError. new_messages() is the live
query that tells the server about each message as it is stored.

Key exports:
  surreal_db - The SurrealDBManager that the whole app shares

Connects to:
  message_service.py - stores messages and delivers what new_messages() yields
  presence_service.py, websocket_service.py, rooms.py (api) - run queries here
  surreal.py, websocket.py (schemas) - models of the records and of a new message
  factory.py - opens the connection and marks everybody offline
"""

import asyncio
import logging
from collections.abc import AsyncGenerator, Iterable
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from surrealdb import RecordID
from surrealdb import AsyncSurreal as open_connection
from surrealdb.connections.async_ws import AsyncWsSurrealConnection

from app.config import DEFAULT_MESSAGE_LIMIT, settings
from app.core.enums import ParticipantRole, PresenceStatus, RoomType
from app.core.exceptions import DatabaseError
from app.schemas.surreal import (
    MessageResponse,
    PresenceResponse,
    RoomParticipant,
    RoomResponse,
)
from app.schemas.websocket import SendMessageWS


logger = logging.getLogger(__name__)

SCHEMA = """
DEFINE TABLE IF NOT EXISTS rooms SCHEMALESS;
DEFINE TABLE IF NOT EXISTS room_participants SCHEMALESS;
DEFINE TABLE IF NOT EXISTS messages SCHEMALESS;
DEFINE TABLE IF NOT EXISTS presence SCHEMALESS;
DEFINE INDEX IF NOT EXISTS one_room_per_pair ON rooms FIELDS pair UNIQUE;
DEFINE INDEX IF NOT EXISTS one_seat_per_user
    ON room_participants FIELDS user_id, room_id UNIQUE;
DEFINE INDEX IF NOT EXISTS seats_in_room ON room_participants FIELDS room_id;
DEFINE INDEX IF NOT EXISTS room_history ON messages FIELDS room_id, created_at;
DEFINE INDEX IF NOT EXISTS unread_messages ON messages FIELDS recipient_id, read_at;
DEFINE INDEX IF NOT EXISTS recent_messages ON messages FIELDS created_at;
DEFINE INDEX IF NOT EXISTS one_message_per_attempt
    ON messages FIELDS sender_id, temp_id UNIQUE;
"""

CREATE_ROOM = """
BEGIN TRANSACTION;
CREATE $room CONTENT $content;
INSERT INTO room_participants $participants;
COMMIT TRANSACTION;
"""

DELETE_ROOM = """
BEGIN TRANSACTION;
DELETE messages WHERE room_id = $room_id;
DELETE room_participants WHERE room_id = $room_id;
DELETE $room;
COMMIT TRANSACTION;
"""

CREATE_MESSAGE = """
BEGIN TRANSACTION;
CREATE $message CONTENT $content;
UPDATE $room SET updated_at = $now;
COMMIT TRANSACTION;
"""

SHARED_ROOMS = """
SELECT VALUE room_id FROM room_participants
WHERE user_id = $first AND room_id IN (
    SELECT VALUE room_id FROM room_participants WHERE user_id = $second
)
"""

CONTACTS = """
SELECT VALUE user_id FROM room_participants
WHERE user_id != $user_id AND room_id IN (
    SELECT VALUE room_id FROM room_participants WHERE user_id = $user_id
)
"""

HISTORY = """
SELECT * FROM messages
WHERE room_id = $room_id AND ($before IS NONE OR created_at < $before)
ORDER BY created_at DESC
LIMIT $limit
"""

UNREAD_COUNTS = """
SELECT room_id, count() AS unread FROM messages
WHERE recipient_id = $user_id AND read_at IS NONE
GROUP BY room_id
"""

MARK_READ = """
UPDATE $message SET read_at = $now
WHERE recipient_id = $reader_id AND read_at IS NONE
RETURN AFTER
"""

NEW_MESSAGES = "LIVE SELECT * FROM messages WHERE $event = 'CREATE'"

MESSAGES_SINCE = "SELECT * FROM messages WHERE created_at > $since ORDER BY created_at"


def _record(table: str, record_id: str) -> RecordID:
    """
    Make a record id from text, with or without the table name in front
    """
    return RecordID(table, record_id.removeprefix(f"{table}:"))


def _new_record(table: str) -> RecordID:
    """
    Make a random record id that starts with the first letter of its table
    """
    return RecordID(table, f"{table[0]}{uuid4().hex}")


def _with_string_id(row: dict[str, Any]) -> dict[str, Any]:
    """
    Copy a row with its record id turned into text
    """
    return {**row, "id": str(row["id"])}


class SurrealDBManager:
    """
    Owns the SurrealDB connection and every query the application runs

    Timestamps are bound as ISO 8601 strings because the server refuses
    the datetime encoding this SDK version sends
    """
    def __init__(self) -> None:
        """
        Start disconnected, so importing the module opens no socket
        """
        self.db: AsyncWsSurrealConnection | None = None
        self._connecting = asyncio.Lock()
        self._opening_room = asyncio.Lock()

    @property
    def is_connected(self) -> bool:
        """
        Whether the current connection is still being read from

        The SDK keeps a dead socket and fails every later call, so the
        state of its reader task is the only honest signal
        """
        if self.db is None:
            return False
        reader = self.db.recv_task
        return reader is None or not reader.done()

    async def connect(self) -> AsyncWsSurrealConnection:
        """
        Return a live connection, replacing one that was lost
        """
        async with self._connecting:
            if self.db is not None and self.is_connected:
                return self.db

            db = open_connection(str(settings.SURREAL_URL))
            if not isinstance(db, AsyncWsSurrealConnection):
                raise DatabaseError("SURREAL_URL must start with ws:// or wss://")
            try:
                await db.connect()
                await db.signin(
                    {
                        "username": settings.SURREAL_USER,
                        "password": settings.SURREAL_PASSWORD,
                    }
                )
                await db.use(settings.SURREAL_NAMESPACE, settings.SURREAL_DATABASE)
                await self._run(db, SCHEMA, {})
            except Exception as exc:
                await db.close()
                raise DatabaseError(f"SurrealDB is unavailable: {exc}") from exc

            self.db = db
            logger.info("Connected to SurrealDB")
            return db

    async def disconnect(self) -> None:
        """
        Close SurrealDB connection
        """
        if self.db is not None:
            await self.db.close()
            self.db = None
            logger.info("Disconnected from SurrealDB")

    async def _run(
        self,
        db: AsyncWsSurrealConnection,
        sql: str,
        params: dict[str,
                     Any],
    ) -> Any:
        """
        Run SurrealQL and return the result of its last statement

        The SDK hands back a failed statement as if it were data, so the
        status of every one is checked
        """
        try:
            response = await db.query_raw(sql, params)
        except Exception as exc:
            raise DatabaseError(f"SurrealDB query failed: {exc}") from exc

        if response.get("error"):
            raise DatabaseError(f"SurrealDB refused a query: {response['error']}")

        failures = [s["result"] for s in response["result"] if s["status"] != "OK"]
        if failures:
            raise DatabaseError(f"SurrealDB statement failed: {'; '.join(failures)}")
        return response["result"][-1]["result"]

    async def _query(self, sql: str, **params: Any) -> Any:
        """
        Run SurrealQL on the shared connection, opening a new one if it was lost
        """
        return await self._run(await self.connect(), sql, params)

    async def is_healthy(self) -> bool:
        """
        Whether the database answers a query right now
        """
        try:
            await self._query("RETURN true")
        except DatabaseError:
            return False
        return True

    async def create_message(
        self,
        sender_id: str,
        sender_username: str,
        message: SendMessageWS,
    ) -> MessageResponse:
        """
        Store ciphertext and move its room to the top of the list

        Storing the same attempt again returns the first result, so a
        client that missed the confirmation can safely repeat itself
        """
        stored = await self._query(
            "SELECT * FROM messages WHERE sender_id = $sender_id AND temp_id = $temp_id",
            sender_id = sender_id,
            temp_id = message.temp_id,
        )
        if stored:
            return MessageResponse(**_with_string_id(stored[0]))

        now = datetime.now(UTC).isoformat()
        record = _new_record("messages")
        content = {
            **message.model_dump(
                mode = "json",
                exclude = {"sender_identity",
                           "recipient_identity"},
            ),
            "sender_id":
            sender_id,
            "sender_username":
            sender_username,
            "created_at":
            now,
        }
        await self._query(
            CREATE_MESSAGE,
            message = record,
            content = content,
            room = _record("rooms",
                           message.room_id),
            now = now,
        )
        return MessageResponse.model_validate({"id": str(record), **content})

    async def get_room_messages(
        self,
        room_id: str,
        limit: int = DEFAULT_MESSAGE_LIMIT,
        before: datetime | None = None,
    ) -> list[MessageResponse]:
        """
        Newest messages of a room, optionally older than a point in time
        """
        rows = await self._query(
            HISTORY,
            room_id = room_id,
            limit = limit,
            before = before.astimezone(UTC).isoformat() if before else None,
        )
        return [MessageResponse(**_with_string_id(row)) for row in rows]

    async def mark_read(
        self,
        message_id: str,
        reader_id: str
    ) -> MessageResponse | None:
        """
        Record that the recipient saw a message, once

        Returns nothing when the reader is not the recipient or the
        message was already read, so neither case notifies the sender
        """
        rows = await self._query(
            MARK_READ,
            message = _record("messages",
                              message_id),
            reader_id = reader_id,
            now = datetime.now(UTC).isoformat(),
        )
        return MessageResponse(**_with_string_id(rows[0])) if rows else None

    async def get_unread_counts(self, user_id: str) -> dict[str, int]:
        """
        Number of unread messages waiting for a user, by room
        """
        rows = await self._query(UNREAD_COUNTS, user_id = user_id)
        return {row["room_id"]: row["unread"] for row in rows}

    async def create_room(self, owner_id: str, member_id: str) -> RoomResponse:
        """
        Create a direct room and seat both participants, or do neither
        """
        now = datetime.now(UTC).isoformat()
        room = _new_record("rooms")
        content = {
            "room_type": RoomType.DIRECT.value,
            "pair": ":".join(sorted((owner_id,
                                     member_id))),
            "created_by": owner_id,
            "created_at": now,
            "updated_at": now,
        }
        seats = ((owner_id, ParticipantRole.OWNER), (member_id, ParticipantRole.MEMBER))
        await self._query(
            CREATE_ROOM,
            room = room,
            content = content,
            participants = [
                {
                    "room_id": str(room),
                    "user_id": user_id,
                    "role": role.value,
                    "joined_at": now,
                } for user_id, role in seats
            ],
        )
        return RoomResponse.model_validate({"id": str(room), **content})

    async def find_direct_room(self, first: str, second: str) -> RoomResponse | None:
        """
        The direct room two users already share, if there is one
        """
        room_ids = await self._query(SHARED_ROOMS, first = first, second = second)
        rooms = await self.get_rooms(room_ids)
        return next(
            (room for room in rooms if room.room_type is RoomType.DIRECT),
            None,
        )

    async def open_direct_room(
        self,
        owner_id: str,
        member_id: str,
    ) -> tuple[RoomResponse,
               bool]:
        """
        The direct room of two users, and whether this call created it

        Both of them can ask at the same moment, so requests take turns.
        The unique index alone would turn the slower one into an error
        """
        async with self._opening_room:
            existing = await self.find_direct_room(owner_id, member_id)
            if existing is not None:
                return existing, False
            return await self.create_room(owner_id, member_id), True

    async def get_rooms(self, room_ids: Iterable[str]) -> list[RoomResponse]:
        """
        Look up rooms by id, most recently active first
        """
        records = [_record("rooms", room_id) for room_id in set(room_ids)]
        if not records:
            return []
        rows = await self._query(
            "SELECT * FROM rooms WHERE id IN $records ORDER BY updated_at DESC",
            records = records,
        )
        return [RoomResponse(**_with_string_id(row)) for row in rows]

    async def get_rooms_for_user(self, user_id: str) -> list[RoomResponse]:
        """
        Get all rooms a user is a participant of
        """
        room_ids = await self._query(
            "SELECT VALUE room_id FROM room_participants WHERE user_id = $user_id",
            user_id = user_id,
        )
        return await self.get_rooms(room_ids)

    async def get_participants(self, room_ids: Iterable[str]) -> list[RoomParticipant]:
        """
        Every seat in the given rooms
        """
        rows = await self._query(
            "SELECT * FROM room_participants WHERE room_id IN $room_ids",
            room_ids = list(room_ids),
        )
        return [RoomParticipant(**row) for row in rows]

    async def is_room_participant(self, room_id: str, user_id: str) -> bool:
        """
        Check whether a user belongs to a given room
        """
        rows = await self._query(
            "SELECT VALUE user_id FROM room_participants "
            "WHERE room_id = $room_id AND user_id = $user_id",
            room_id = room_id,
            user_id = user_id,
        )
        return bool(rows)

    async def get_contact_ids(self, user_id: str) -> set[str]:
        """
        Everyone who shares at least one room with a user
        """
        return set(await self._query(CONTACTS, user_id = user_id))

    async def delete_room(self, room_id: str) -> None:
        """
        Delete a room with its messages and participants, or none of them
        """
        await self._query(
            DELETE_ROOM,
            room_id = room_id,
            room = _record("rooms",
                           room_id),
        )

    async def set_presence(
        self,
        user_id: str,
        status: PresenceStatus,
    ) -> PresenceResponse:
        """
        Record a user's presence as of now
        """
        presence = PresenceResponse(
            user_id = user_id,
            status = status,
            last_seen = datetime.now(UTC),
        )
        await self._query(
            "UPSERT $record CONTENT $content",
            record = RecordID("presence",
                              user_id),
            content = presence.model_dump(mode = "json"),
        )
        return presence

    async def get_presence(self, user_ids: Iterable[str]) -> list[PresenceResponse]:
        """
        Last known presence of the given users
        """
        rows = await self._query(
            "SELECT * FROM presence WHERE user_id IN $user_ids",
            user_ids = list(user_ids),
        )
        return [PresenceResponse(**row) for row in rows]

    async def clear_presence(self) -> None:
        """
        Mark everyone offline, because no socket survives a restart
        """
        await self._query(
            "UPDATE presence SET status = $offline WHERE status != $offline",
            offline = PresenceStatus.OFFLINE.value,
        )

    async def new_messages(
        self,
        since: datetime | None = None,
    ) -> AsyncGenerator[MessageResponse]:
        """
        Yield each message as it is stored, until the connection drops

        Passing the time of the last message seen replays what was
        stored while nobody was listening. A message can then arrive
        twice, never zero times
        """
        db = await self.connect()
        reader = db.recv_task
        if reader is None:
            raise DatabaseError("This SurrealDB connection has no live queries")
        live_id = await self._run(db, NEW_MESSAGES, {})
        stream = await db.subscribe_live(live_id)

        if since is not None:
            missed = await self._run(
                db,
                MESSAGES_SINCE,
                {"since": since.astimezone(UTC).isoformat()},
            )
            for row in missed:
                yield MessageResponse(**_with_string_id(row))

        while True:
            upcoming = asyncio.ensure_future(anext(stream))
            try:
                await asyncio.wait(
                    {upcoming,
                     reader},
                    return_when = asyncio.FIRST_COMPLETED,
                )
                if not upcoming.done():
                    raise DatabaseError("SurrealDB connection lost")
                yield MessageResponse(**_with_string_id(upcoming.result()))
            finally:
                upcoming.cancel()


surreal_db = SurrealDBManager()
