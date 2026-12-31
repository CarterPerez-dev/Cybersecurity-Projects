"""
©AngelaMos | 2026
surreal.py

Models for the records that SurrealDB returns

The tables in SurrealDB have no fixed fields, so these models check what comes
back. A MessageResponse has ciphertext, nonce and header as the browser of the
sender made them. The server has no key for the ciphertext, but it can read the
header, which is JSON with public keys and message numbers.

Key exports:
  MessageResponse, RoomResponse - A message and a room
  RoomParticipant, PresenceResponse - A seat in a room, and a user's presence

Connects to:
  surreal_manager.py - builds them from the results of its queries
  message_service.py - delivers each new MessageResponse
  rooms.py (api) - returns the messages as the history of a room
  enums.py - PresenceStatus and RoomType
"""

from datetime import datetime

from pydantic import BaseModel

from app.core.enums import PresenceStatus, RoomType


class MessageResponse(BaseModel):
    """
    Ciphertext message as stored in SurrealDB
    """
    id: str
    temp_id: str
    room_id: str
    sender_id: str
    recipient_id: str
    ciphertext: str
    nonce: str
    header: str
    sender_username: str
    created_at: datetime
    read_at: datetime | None = None


class RoomResponse(BaseModel):
    """
    Room as stored in SurrealDB
    """
    id: str
    room_type: RoomType
    created_by: str
    created_at: datetime
    updated_at: datetime


class RoomParticipant(BaseModel):
    """
    One user's seat in one room
    """
    room_id: str
    user_id: str
    role: str = "member"
    joined_at: datetime


class PresenceResponse(BaseModel):
    """
    Last known presence of a user
    """
    user_id: str
    status: PresenceStatus
    last_seen: datetime
