"""
©AngelaMos | 2026
rooms.py

Request and response models for conversations

A room is described for the user who asks, so unread_count is the number of
messages up to updated_at that this user has not read. The browser adds those
that come later. A room has no name, because the browser shows the other
participant instead. The room as it is stored is another model, RoomResponse in
surreal.py.

Key exports:
  CreateRoomRequest - Names the person to open a room with
  RoomAPIResponse, RoomListResponse - One room, and all rooms of a user
  ParticipantResponse - One of the people in a RoomAPIResponse

Connects to:
  rooms.py (api) - reads the request and builds the responses
  enums.py - RoomType
  chat.ts - Room and Participant, the same shapes in TypeScript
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
