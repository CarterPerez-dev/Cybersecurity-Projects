"""
©AngelaMos | 2026
rooms.py
"""

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel

from app.core.enums import RoomType


class CreateRoomRequest(BaseModel):
    """
    Request to open a conversation with another user
    """
    participant_id: UUID


class ParticipantResponse(BaseModel):
    """
    Participant in a room
    """
    user_id: str
    username: str
    display_name: str
    role: str = "member"
    joined_at: datetime


class RoomAPIResponse(BaseModel):
    """
    Room response for API
    """
    id: str
    type: RoomType
    name: str | None = None
    participants: list[ParticipantResponse]
    unread_count: int = 0
    is_encrypted: bool = True
    created_at: datetime
    updated_at: datetime


class RoomListResponse(BaseModel):
    """
    List of rooms response
    """
    rooms: list[RoomAPIResponse]
