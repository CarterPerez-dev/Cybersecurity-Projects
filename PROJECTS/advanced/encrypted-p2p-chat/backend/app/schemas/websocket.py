"""
©AngelaMos | 2026
websocket.py

Messages that go over the WebSocket, in both directions

The first four models check what a client sends. The others are what the server
sends, each with a type that the browser switches on. SendMessageWS names the
X25519 identity keys that a message was encrypted with and for, so the server
can refuse one that uses a replaced key.

Key exports:
  SendMessageWS, SetTypingWS, SetPresenceWS, MarkReadWS - From a client
  EncryptedMessageWS, MessageSentWS, ErrorMessageWS - The main ones to a client

Connects to:
  websocket_service.py - checks what clients send, and sends TypingIndicatorWS
  rooms.py (api) - sends RoomCreatedWS
  message_service.py, presence_service.py, websocket_manager.py - send the others
  surreal_manager.py - stores a SendMessageWS without its two identities
  websocket.ts - the same messages as TypeScript types
"""

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field

from app.config import (
    ENCRYPTED_CONTENT_MAX_LENGTH,
    HEADER_MAX_LENGTH,
    IDENTITY_KEY_LENGTH,
    MESSAGE_ID_MAX_LENGTH,
    NONCE_MAX_LENGTH,
    ROOM_ID_MAX_LENGTH,
    TEMP_ID_MAX_LENGTH,
    WS_MESSAGE_TYPE_ENCRYPTED,
    WS_MESSAGE_TYPE_ERROR,
    WS_MESSAGE_TYPE_HEARTBEAT,
    WS_MESSAGE_TYPE_PRESENCE,
    WS_MESSAGE_TYPE_RECEIPT,
    WS_MESSAGE_TYPE_TYPING,
)
from app.core.enums import PresenceStatus


class SendMessageWS(BaseModel):
    """
    Ciphertext a client asks the server to store and deliver

    The identities are the keys it was encrypted with and for. A message
    is only taken while both are the published ones, so nobody writes to
    a browser the recipient has replaced, or from one they cannot answer
    """
    sender_identity: str = Field(min_length = 1, max_length = IDENTITY_KEY_LENGTH)
    recipient_id: UUID
    recipient_identity: str = Field(min_length = 1, max_length = IDENTITY_KEY_LENGTH)
    room_id: str = Field(min_length = 1, max_length = ROOM_ID_MAX_LENGTH)
    ciphertext: str = Field(min_length = 1, max_length = ENCRYPTED_CONTENT_MAX_LENGTH)
    nonce: str = Field(min_length = 1, max_length = NONCE_MAX_LENGTH)
    header: str = Field(min_length = 1, max_length = HEADER_MAX_LENGTH)
    temp_id: str = Field(min_length = 1, max_length = TEMP_ID_MAX_LENGTH)


class SetTypingWS(BaseModel):
    """
    A client reporting that its user started or stopped typing
    """
    room_id: str = Field(min_length = 1, max_length = ROOM_ID_MAX_LENGTH)
    is_typing: bool = False


class SetPresenceWS(BaseModel):
    """
    A client reporting a change in its user's presence
    """
    status: PresenceStatus


class MarkReadWS(BaseModel):
    """
    A client reporting that its user has seen a message
    """
    message_id: str = Field(min_length = 1, max_length = MESSAGE_ID_MAX_LENGTH)


class BaseWSMessage(BaseModel):
    """
    Base WebSocket message with common fields
    """
    type: str
    timestamp: datetime | None = None


class EncryptedMessageWS(BaseWSMessage):
    """
    Encrypted message pushed to its recipient
    """
    type: str = WS_MESSAGE_TYPE_ENCRYPTED
    message_id: str
    sender_id: str
    recipient_id: str
    room_id: str
    ciphertext: str
    nonce: str
    header: str
    sender_username: str


class TypingIndicatorWS(BaseWSMessage):
    """
    Typing indicator shown to the other members of a room
    """
    type: str = WS_MESSAGE_TYPE_TYPING
    user_id: str
    username: str
    room_id: str
    is_typing: bool


class PresenceUpdateWS(BaseWSMessage):
    """
    Presence of a user, sent to everyone who shares a room with them
    """
    type: str = WS_MESSAGE_TYPE_PRESENCE
    user_id: str
    status: PresenceStatus
    last_seen: datetime


class ReadReceiptWS(BaseWSMessage):
    """
    Message read receipt
    """
    type: str = WS_MESSAGE_TYPE_RECEIPT
    message_id: str
    room_id: str
    user_id: str
    read_at: datetime


class ErrorMessageWS(BaseWSMessage):
    """
    Error message sent over WebSocket
    """
    type: str = WS_MESSAGE_TYPE_ERROR
    error_code: str
    error_message: str
    details: dict[str, Any] | None = None


class WSHeartbeat(BaseWSMessage):
    """
    WebSocket heartbeat ping
    """
    type: str = WS_MESSAGE_TYPE_HEARTBEAT


class RoomCreatedWS(BaseWSMessage):
    """
    Room created notification sent over WebSocket
    """
    type: str = "room_created"
    room_id: str
    room_type: str
    participants: list[dict[str, Any]]
    is_encrypted: bool
    created_at: datetime
    updated_at: datetime


class MessageSentWS(BaseWSMessage):
    """
    Confirmation sent back to sender after message is stored
    """
    type: str = "message_sent"
    temp_id: str
    message_id: str
    room_id: str
    status: str = "sent"
    created_at: datetime
