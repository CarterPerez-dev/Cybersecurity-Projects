"""
©AngelaMos | 2026
presence_service.py

Tells people which of their contacts are online

announce() stores the presence of a user and sends it to everybody who shares a
room with them. Somebody who closes a browser closes all tabs at once, so the
announcements about one user take turns. Otherwise the answers of the database
could overtake each other, and the last word would be that a tab is still open.
send_contacts_to() goes the other way and sends a user the presence of all their
contacts. If SurrealDB fails, that is logged and nobody loses a connection over it.

If SurrealDB is away, nobody asks for any of this a second time, because the
sockets stay open or are gone already. So what could not be done is remembered,
and catch_up() does it with the next ping that one of the open sockets gets.

Connects to:
  websocket_manager.py - works out the presence of a user and reaches the sockets
  surreal_manager.py - stores presence and finds the contacts
  websocket.py (api) - announces a user when a socket opens or ends, and has
    catch_up() run after every ping
  websocket_service.py - announces a user who looks away or comes back
  rooms.py (api) - sends it to both people in a new room
"""

import asyncio
import logging
from collections import defaultdict
from collections.abc import Awaitable, Callable
from uuid import UUID

from app.core.exceptions import DatabaseError, DatabaseUnavailableError
from app.core.surreal_manager import surreal_db
from app.core.websocket_manager import connection_manager
from app.schemas.websocket import PresenceUpdateWS


logger = logging.getLogger(__name__)

Errand = Callable[[UUID], Awaitable[None]]


class PresenceService:
    """
    Records who is online and keeps their contacts informed

    Presence is a courtesy, so a failure here is logged and never costs
    anyone their connection
    """
    def __init__(self) -> None:
        """
        Start with nothing to make up for
        """
        self._overdue: set[tuple[Errand, UUID]] = set()
        self._announcing = defaultdict[UUID, asyncio.Lock](asyncio.Lock)

    async def announce(self, user_id: UUID) -> None:
        """
        Record how present a user is and tell everyone they share a room with
        """
        await self._attempt(self._announce, user_id)

    async def send_contacts_to(self, user_id: UUID) -> None:
        """
        Send a user the current presence of everyone they talk to
        """
        await self._attempt(self._send_contacts_to, user_id)

    async def catch_up(self) -> None:
        """
        Do what could not be done while SurrealDB was away
        """
        while self._overdue:
            if not await self._attempt(*self._overdue.pop()):
                return

    async def _attempt(self, errand: Errand, user_id: UUID) -> bool:
        """
        Do something for a user, or remember it if SurrealDB is away
        """
        try:
            await errand(user_id)
        except asyncio.CancelledError:
            self._overdue.add((errand, user_id))
            raise
        except DatabaseError as exc:
            logger.warning("Could not pass on presence for %s: %s", user_id, exc)
            if isinstance(exc, DatabaseUnavailableError):
                self._overdue.add((errand, user_id))
                return False
        return True

    async def _announce(self, user_id: UUID) -> None:
        """
        Store the presence of a user and send it to their contacts
        """
        async with self._announcing[user_id]:
            status = connection_manager.presence_of(user_id)
            presence = await surreal_db.set_presence(str(user_id), status)
            contacts = await surreal_db.get_contact_ids(str(user_id))
            connection_manager.send_to_users(
                contacts,
                PresenceUpdateWS(**presence.model_dump()),
            )

    @staticmethod
    async def _send_contacts_to(user_id: UUID) -> None:
        """
        Look up the contacts of a user and send their stored presence
        """
        contacts = await surreal_db.get_contact_ids(str(user_id))
        for presence in await surreal_db.get_presence(contacts):
            connection_manager.send_to_user(
                user_id,
                PresenceUpdateWS(**presence.model_dump()),
            )


presence_service = PresenceService()
