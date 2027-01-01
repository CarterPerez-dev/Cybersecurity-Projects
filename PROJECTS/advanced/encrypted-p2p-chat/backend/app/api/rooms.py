"""
©AngelaMos | 2026
rooms.py

Routes for conversations and their encrypted history

A room belongs to two people and exists once per pair, so opening it again
returns the same one. Anybody else gets the same 404 as for a room that does
not exist. The history comes one page at a time, the newest messages first, and
somebody can ask for only what they have not read yet. Only the person who opened
a room can delete it.

Connects to:
  surreal_manager.py - stores the rooms and messages
  websocket_manager.py, presence_service.py - introduce both people in a new room
  rooms.py, surreal.py (schemas) - request and response models
  User.py - names of the people in a room
  api-client.ts - lists and opens rooms and loads the history
"""

import logging
from collections.abc import Iterable
from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
    status,
)
from pydantic import BaseModel
from sqlmodel import col, select
from sqlmodel.ext.asyncio.session import AsyncSession

from app.config import (
    DEFAULT_MESSAGE_LIMIT,
    MAX_MESSAGE_LIMIT,
)
from app.core.dependencies import current_user
from app.core.enums import ParticipantRole
from app.core.surreal_manager import surreal_db
from app.core.websocket_manager import connection_manager
from app.models.Base import get_session
from app.models.User import User
from app.schemas.rooms import (
    CreateRoomRequest,
    ParticipantResponse,
    RoomAPIResponse,
    RoomListResponse,
)
from app.schemas.surreal import MessageResponse, RoomResponse
from app.schemas.websocket import RoomCreatedWS
from app.services.presence_service import presence_service


logger = logging.getLogger(__name__)

router = APIRouter(prefix = "/rooms", tags = ["rooms"])


class MessagePage(BaseModel):
    """
    Newest messages of a room and whether older ones remain
    """
    messages: list[MessageResponse]
    has_more: bool


async def _describe_rooms(
    session: AsyncSession,
    rooms: list[RoomResponse],
    viewer_id: UUID,
) -> list[RoomAPIResponse]:
    """
    Build API responses for rooms as one of their members sees them
    """
    seats = await surreal_db.get_participants(room.id for room in rooms)
    users = await _users_by_id(session, (seat.user_id for seat in seats))
    unread = await surreal_db.get_unread_counts(str(viewer_id), rooms)

    members: dict[str, list[ParticipantResponse]] = {room.id: [] for room in rooms}
    for seat in seats:
        user = users.get(seat.user_id)
        if user is not None:
            members[seat.room_id].append(
                ParticipantResponse(
                    user_id = seat.user_id,
                    username = user.username,
                    display_name = user.display_name,
                    role = seat.role,
                    joined_at = seat.joined_at,
                )
            )

    return [
        RoomAPIResponse(
            id = room.id,
            type = room.room_type,
            participants = members[room.id],
            unread_count = unread.get(room.id,
                                      0),
            created_at = room.created_at,
            updated_at = room.updated_at,
        ) for room in rooms
    ]


async def _users_by_id(
    session: AsyncSession,
    user_ids: Iterable[str],
) -> dict[str,
          User]:
    """
    Bulk fetch users by id and return a mapping keyed by string uuid
    """
    wanted = {UUID(user_id) for user_id in user_ids}
    if not wanted:
        return {}
    users = await session.exec(select(User).where(col(User.id).in_(wanted)))
    return {str(user.id): user for user in users.all()}


async def _room_for_member(room_id: str, user: User) -> RoomResponse:
    """
    Look up a room the user belongs to

    A room that does not exist and one the user may not see answer the
    same way, so the response does not confirm which ids are real
    """
    if await surreal_db.is_room_participant(room_id, str(user.id)):
        rooms = await surreal_db.get_rooms([room_id])
        if rooms:
            return rooms[0]
    raise HTTPException(
        status_code = status.HTTP_404_NOT_FOUND,
        detail = "Room not found",
    )


@router.post("", status_code = status.HTTP_201_CREATED)
async def create_room(
    body: CreateRoomRequest,
    user: User = Depends(current_user),
    session: AsyncSession = Depends(get_session),
) -> RoomAPIResponse:
    """
    Open a direct conversation, or return the one that already exists
    """
    if body.participant_id == user.id:
        raise HTTPException(
            status_code = status.HTTP_400_BAD_REQUEST,
            detail = "Cannot start a conversation with yourself",
        )

    participant = await session.get(User, body.participant_id)
    if participant is None or not participant.is_active:
        raise HTTPException(
            status_code = status.HTTP_404_NOT_FOUND,
            detail = "Participant not found",
        )

    room, is_new = await surreal_db.open_direct_room(
        str(user.id),
        str(participant.id),
    )
    if is_new:
        logger.info("User %s opened room %s", user.id, room.id)
        await _introduce(session, room, user.id, participant.id)
    return (await _describe_rooms(session, [room], user.id))[0]


async def _introduce(
    session: AsyncSession,
    room: RoomResponse,
    owner_id: UUID,
    invited_id: UUID,
) -> None:
    """
    Show a new room to the invited person, and each of them the other's
    presence
    """
    invited = (await _describe_rooms(session, [room], invited_id))[0]
    connection_manager.send_to_user(
        invited_id,
        RoomCreatedWS(
            room_id = invited.id,
            room_type = invited.type,
            participants = [
                member.model_dump(mode = "json") for member in invited.participants
            ],
            is_encrypted = invited.is_encrypted,
            created_at = invited.created_at,
            updated_at = invited.updated_at,
        ),
    )
    for member_id in (owner_id, invited_id):
        await presence_service.send_contacts_to(member_id)


@router.get("", status_code = status.HTTP_200_OK)
async def list_rooms(
    user: User = Depends(current_user),
    session: AsyncSession = Depends(get_session),
) -> RoomListResponse:
    """
    List rooms in which the current user is a participant
    """
    rooms = await surreal_db.get_rooms_for_user(str(user.id))
    return RoomListResponse(rooms = await _describe_rooms(session, rooms, user.id))


@router.get("/{room_id}", status_code = status.HTTP_200_OK)
async def get_room(
    room_id: str,
    user: User = Depends(current_user),
    session: AsyncSession = Depends(get_session),
) -> RoomAPIResponse:
    """
    Return a single room the current user belongs to
    """
    room = await _room_for_member(room_id, user)
    return (await _describe_rooms(session, [room], user.id))[0]


@router.get("/{room_id}/messages", status_code = status.HTTP_200_OK)
async def get_room_messages(
    room_id: str,
    user: User = Depends(current_user),
    limit: Annotated[int,
                     Query(ge = 1,
                           le = MAX_MESSAGE_LIMIT)] = DEFAULT_MESSAGE_LIMIT,
    before: datetime | None = None,
    unread: bool = False,
) -> MessagePage:
    """
    Return ciphertext messages for a room, newest first

    Paging by time instead of by offset keeps a page stable while new
    messages arrive
    """
    room = await _room_for_member(room_id, user)
    messages = await surreal_db.get_room_messages(
        room.id,
        limit + 1,
        before,
        unread_by = str(user.id) if unread else None,
    )
    return MessagePage(messages = messages[: limit], has_more = len(messages) > limit)


@router.delete("/{room_id}", status_code = status.HTTP_204_NO_CONTENT)
async def delete_room(
    room_id: str,
    user: User = Depends(current_user),
) -> None:
    """
    Delete a room owned by the current user along with its messages
    """
    room = await _room_for_member(room_id, user)
    seats = await surreal_db.get_participants([room.id])
    is_owner = any(
        seat.user_id == str(user.id) and seat.role == ParticipantRole.OWNER
        for seat in seats
    )
    if not is_owner:
        raise HTTPException(
            status_code = status.HTTP_403_FORBIDDEN,
            detail = "Only the room owner can delete it",
        )

    await surreal_db.delete_room(room.id)
    logger.info("Deleted room %s by user %s", room.id, user.id)
