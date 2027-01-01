"""
©AngelaMos | 2026
enums.py

Fixed values for presence, rooms and the roles in them

They are stored in SurrealDB and sent to the browser as their text. The only
type of room is a direct one between two people.

Key exports:
  PresenceStatus, RoomType, ParticipantRole - The three enums

Connects to:
  websocket_manager.py - picks the first PresenceStatus that a tab of a user has
  surreal_manager.py - writes the values into rooms, seats and presence
  rooms.py (api) - lets only an OWNER delete a room
  chat.ts - the same values as TypeScript types
"""

from enum import StrEnum


class PresenceStatus(StrEnum):
    """
    User presence status
    """
    ONLINE = "online"
    AWAY = "away"
    OFFLINE = "offline"


class RoomType(StrEnum):
    """
    Chat room types
    """
    DIRECT = "direct"


class ParticipantRole(StrEnum):
    """
    What a member may do in a room
    """
    OWNER = "owner"
    MEMBER = "member"
