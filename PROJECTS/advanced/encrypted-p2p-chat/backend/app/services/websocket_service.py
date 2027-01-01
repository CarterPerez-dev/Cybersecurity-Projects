"""
©AngelaMos | 2026
websocket_service.py

Acts on what clients send over the WebSocket

route_message() checks a message against the schema for its type and calls the
handler. A refusal is answered with a code, a reason and the temp_id of the
client, so a sender knows what did not arrive. A chat message only goes through
if both people are in the room, the X25519 identity keys it names for them are
the published ones, and the sender stays below the limit per minute. One that is
stored already is confirmed once more, and none of that is checked again.

If a database is away, the client is told that as well. The chat messages that wait
behind this one are told the same before anything is asked for them, and do not
count for the limit. The database may have stored the message all the same, and then
the next attempt with this temp_id is the repeat that is only confirmed.

Key exports:
  websocket_service - The instance that the endpoint uses
  RejectedMessageError - A refusal with its code and reason

Connects to:
  websocket.py (api) - passes on what it receives
  websocket.py (schemas) - models for the four types of messages
  message_service.py, presence_service.py - do what a message asks for
  prekey_service.py - looks up the published X25519 identity keys
  outage.py - ends what takes too long because a database does not answer, and the
    Pause for chat messages after that
"""

import logging
import time
from collections import defaultdict, deque
from collections.abc import Awaitable, Callable
from contextlib import nullcontext
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ValidationError

from app.config import (
    RATE_LIMIT_WINDOW_SECONDS,
    TEMP_ID_MAX_LENGTH,
    WS_MESSAGE_TYPE_ENCRYPTED,
    WS_MESSAGE_TYPE_HEARTBEAT,
    WS_MESSAGE_TYPE_PRESENCE,
    WS_MESSAGE_TYPE_RECEIPT,
    WS_MESSAGE_TYPE_TYPING,
    settings,
)
from app.core.exceptions import DatabaseUnavailableError
from app.core.outage import answered_in_time, Pause
from app.core.surreal_manager import surreal_db
from app.core.websocket_manager import Connection, connection_manager
from app.models.Base import async_session_maker
from app.schemas.websocket import (
    MarkReadWS,
    SendMessageWS,
    SetPresenceWS,
    SetTypingWS,
    TypingIndicatorWS,
)
from app.services.message_service import message_service
from app.services.prekey_service import prekey_service
from app.services.presence_service import presence_service


logger = logging.getLogger(__name__)

Handler = Callable[[Connection, Any], Awaitable[None]]


class RejectedMessageError(Exception):
    """
    Raised when a client's message is refused, with a reason to show it
    """
    def __init__(self, code: str, reason: str) -> None:
        """
        Keep the machine-readable code next to the human reason
        """
        self.code = code
        self.reason = reason
        super().__init__(reason)


class WebSocketService:
    """
    Validates what clients send over the socket and acts on it
    """
    def __init__(self) -> None:
        """
        Start with no send history
        """
        self._sent_at: defaultdict[UUID, deque[float]] = defaultdict(deque)
        self._chat_pause = Pause()
        self._handlers: dict[str,
                             tuple[type[BaseModel],
                                   Handler]] = {
                                       WS_MESSAGE_TYPE_ENCRYPTED:
                                       (SendMessageWS,
                                        self._send_message),
                                       WS_MESSAGE_TYPE_TYPING:
                                       (SetTypingWS,
                                        self._set_typing),
                                       WS_MESSAGE_TYPE_PRESENCE:
                                       (SetPresenceWS,
                                        self._set_presence),
                                       WS_MESSAGE_TYPE_RECEIPT:
                                       (MarkReadWS,
                                        self._mark_read),
                                   }

    async def route_message(self, connection: Connection, message: Any) -> None:
        """
        Act on one client message, or answer with why it was refused

        A refusal names the client's temp_id, because a sender who is
        never told believes the message was delivered
        """
        if not isinstance(message, dict):
            message = {}
        kind = message.get("type")
        if kind == WS_MESSAGE_TYPE_HEARTBEAT:
            return

        temp_id = message.get("temp_id")
        if not isinstance(temp_id, str) or len(temp_id) > TEMP_ID_MAX_LENGTH:
            temp_id = None

        is_chat_message = kind == WS_MESSAGE_TYPE_ENCRYPTED
        pause = self._chat_pause.respected() if is_chat_message else nullcontext()
        try:
            async with pause, answered_in_time():
                await self._dispatch(connection, kind, message)
        except RejectedMessageError as refusal:
            logger.warning("Refused a message from %s: %s", connection.user_id, refusal)
            connection.send_error(refusal.code, refusal.reason, temp_id)
        except DatabaseUnavailableError as exc:
            logger.error("Failed on a message from %s: %s", connection.user_id, exc)
            connection.send_error("processing_error", exc.public_message, temp_id)
        except Exception:
            logger.exception("Failed on a message from %s", connection.user_id)
            connection.send_error(
                "processing_error",
                "The server could not process that message",
                temp_id,
            )

    async def _dispatch(
        self,
        connection: Connection,
        kind: Any,
        message: dict[str,
                      Any],
    ) -> None:
        """
        Check a message against its schema and hand it to the right handler
        """
        if not isinstance(kind, str) or kind not in self._handlers:
            raise RejectedMessageError("unknown_type", "Unknown message type")

        schema, handle = self._handlers[kind]
        await handle(connection, self._parse(schema, message))

    @staticmethod
    def _parse(schema: type[BaseModel], message: dict[str, Any]) -> Any:
        """
        Validate a message, or refuse it with the names of the bad fields
        """
        try:
            return schema.model_validate(message)
        except ValidationError as exc:
            fields = sorted({str(error["loc"][0]) for error in exc.errors()})
            raise RejectedMessageError(
                "invalid_message",
                f"Invalid or missing: {', '.join(fields)}",
            ) from exc

    def _take_send_slot(self, user_id: UUID) -> bool:
        """
        Whether a user may send another message in the current window
        """
        now = time.monotonic()
        window = self._sent_at[user_id]
        while window and now - window[0] > RATE_LIMIT_WINDOW_SECONDS:
            window.popleft()
        if len(window) >= settings.RATE_LIMIT_MESSAGES_PER_MINUTE:
            return False
        window.append(now)
        return True

    @staticmethod
    async def _members_including(room_id: str, *required: UUID) -> set[str]:
        """
        Member ids of a room, refusing unless every given user is one
        """
        seats = await surreal_db.get_participants([room_id])
        members = {seat.user_id for seat in seats}
        if not {str(user_id) for user_id in required} <= members:
            raise RejectedMessageError("not_a_member", "Not a member of this room")
        return members

    async def _send_message(
        self,
        connection: Connection,
        message: SendMessageWS,
    ) -> None:
        """
        Check the rate, the room and both X25519 identity keys, then store the message
        """
        if await message_service.confirm_again(connection.user_id, message.temp_id):
            return
        if not self._take_send_slot(connection.user_id):
            raise RejectedMessageError("rate_limited", "Sending too fast")
        await self._members_including(
            message.room_id,
            connection.user_id,
            message.recipient_id,
        )
        async with async_session_maker() as session:
            published = await prekey_service.get_identity_keys(
                session,
                connection.user_id,
                message.recipient_id,
            )
        if published.get(connection.user_id) != message.sender_identity:
            raise RejectedMessageError(
                "replaced_identity",
                "You signed in on another browser. Reload to chat from this one",
            )
        if published.get(message.recipient_id) != message.recipient_identity:
            raise RejectedMessageError(
                "stale_identity",
                "The recipient has new encryption keys",
            )
        await message_service.send(connection.user_id, connection.username, message)

    async def _set_typing(self, connection: Connection, message: SetTypingWS) -> None:
        """
        Tell the other members of a room that somebody started or stopped typing
        """
        members = await self._members_including(message.room_id, connection.user_id)
        user_id = str(connection.user_id)
        connection_manager.send_to_users(
            members - {user_id},
            TypingIndicatorWS(
                user_id = user_id,
                username = connection.username,
                room_id = message.room_id,
                is_typing = message.is_typing,
            ),
        )

    async def _set_presence(
        self,
        connection: Connection,
        message: SetPresenceWS,
    ) -> None:
        """
        Save the status of one tab and announce the presence of its user
        """
        connection.status = message.status
        await presence_service.announce(connection.user_id)

    async def _mark_read(self, connection: Connection, message: MarkReadWS) -> None:
        """
        Mark a message as read by the user of this socket
        """
        await message_service.mark_read(connection.user_id, message.message_id)


websocket_service = WebSocketService()
