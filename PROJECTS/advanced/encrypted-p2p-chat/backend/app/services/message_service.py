"""
©AngelaMos | 2026
message_service.py

Stores encrypted messages and delivers them to open sockets

send() stores a message and confirms it to its sender. A client that missed the
confirmation sends the message again, and gets it from confirm_again(). The
recipient gets a message from deliver_forever(), one task that follows a live
query on all new messages. After a lost connection it replays what was stored in
the meantime and skips the messages it remembers as delivered. mark_read() sends
a receipt to the sender.

Connects to:
  surreal_manager.py - stores messages and yields the new ones
  websocket_manager.py - queues messages for the sockets of a user
  websocket_service.py - calls send(), confirm_again() and mark_read()
  factory.py - runs deliver_forever() while the app is up
"""

import asyncio
import logging
from collections import deque
from datetime import UTC, datetime
from uuid import UUID

from app.config import (
    SURREAL_RECONNECT_SECONDS,
    SURREAL_REPLAY_MEMORY,
    SURREAL_REPLAY_OVERLAP,
)
from app.core.exceptions import DatabaseError
from app.core.surreal_manager import surreal_db
from app.core.websocket_manager import connection_manager
from app.schemas.surreal import MessageResponse
from app.schemas.websocket import (
    EncryptedMessageWS,
    MessageSentWS,
    ReadReceiptWS,
    SendMessageWS,
)


logger = logging.getLogger(__name__)


class MessageService:
    """
    Stores ciphertext, delivers it, and reports back to its sender

    The server never holds a key, so nothing here can read a message
    """
    async def send(
        self,
        sender_id: UUID,
        sender_username: str,
        message: SendMessageWS,
    ) -> None:
        """
        Store a message and confirm it to its sender

        Storing it is also what delivers it, through the feed below
        """
        stored = await surreal_db.create_message(
            str(sender_id),
            sender_username,
            message,
        )
        self._confirm(sender_id, stored)

    async def confirm_again(self, sender_id: UUID, temp_id: str) -> bool:
        """
        Confirm a message that was stored before, and say whether there is one
        """
        stored = await surreal_db.find_attempt(str(sender_id), temp_id)
        if stored is None:
            return False
        self._confirm(sender_id, stored)
        return True

    @staticmethod
    def _confirm(sender_id: UUID, stored: MessageResponse) -> None:
        """
        Tell every open tab of the sender that a message is stored
        """
        connection_manager.send_to_user(
            sender_id,
            MessageSentWS(
                temp_id = stored.temp_id,
                message_id = stored.id,
                room_id = stored.room_id,
                created_at = stored.created_at,
            ),
        )

    async def mark_read(self, reader_id: UUID, message_id: str) -> None:
        """
        Record that a message was seen and tell its sender the first time
        """
        message = await surreal_db.mark_read(message_id, str(reader_id))
        if message is None or message.read_at is None:
            return
        connection_manager.send_to_user(
            UUID(message.sender_id),
            ReadReceiptWS(
                message_id = message.id,
                room_id = message.room_id,
                user_id = str(reader_id),
                read_at = message.read_at,
            ),
        )

    async def deliver_forever(self) -> None:
        """
        Push every stored message to its recipient while the app runs

        A lost database connection is retried, and the messages stored
        in the meantime are replayed. The replay starts a little early,
        because a message is dated before it is stored and can become
        visible after one with a later date
        """
        delivered_until = datetime.now(UTC)
        delivered: deque[str] = deque(maxlen = SURREAL_REPLAY_MEMORY)
        while True:
            try:
                async for message in surreal_db.new_messages(since = delivered_until -
                                                             SURREAL_REPLAY_OVERLAP):
                    if message.id in delivered:
                        continue
                    self._deliver(message)
                    delivered.append(message.id)
                    delivered_until = max(delivered_until, message.created_at)
            except DatabaseError as exc:
                logger.warning("Message feed interrupted, retrying: %s", exc)
            except Exception:
                logger.exception("Message feed failed, retrying")
            await asyncio.sleep(SURREAL_RECONNECT_SECONDS)

    def _deliver(self, message: MessageResponse) -> None:
        """
        Queue a stored message for every open socket of its recipient
        """
        connection_manager.send_to_user(
            UUID(message.recipient_id),
            EncryptedMessageWS(
                message_id = message.id,
                sender_id = message.sender_id,
                recipient_id = message.recipient_id,
                room_id = message.room_id,
                ciphertext = message.ciphertext,
                nonce = message.nonce,
                header = message.header,
                sender_username = message.sender_username,
                timestamp = message.created_at,
            ),
        )


message_service = MessageService()
