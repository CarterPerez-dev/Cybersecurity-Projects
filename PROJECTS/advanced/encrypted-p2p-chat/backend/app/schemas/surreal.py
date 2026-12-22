"""
©AngelaMos | 2026
surreal.py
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
