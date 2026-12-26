"""
©AngelaMos | 2026
enums.py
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
