"""
©AngelaMos | 2026
presence_service.py

Tells people which of their contacts are online

announce() stores the presence of a user and sends it to everybody who shares a
room with them. send_contacts_to() goes the other way and sends a user the
presence of all their contacts. If SurrealDB fails, that is logged and nobody
loses a connection over it.

Connects to:
  websocket_manager.py - works out the presence of a user and reaches the sockets
  surreal_manager.py - stores presence and finds the contacts
  websocket.py (api), websocket_service.py - announce a user whose tabs changed
  rooms.py (api) - sends it to both people in a new room
"""

import logging
from uuid import UUID

from app.core.exceptions import DatabaseError
from app.core.surreal_manager import surreal_db
from app.core.websocket_manager import connection_manager
from app.schemas.websocket import PresenceUpdateWS


logger = logging.getLogger(__name__)


class PresenceService:
    """
    Records who is online and keeps their contacts informed

    Presence is a courtesy, so a failure here is logged and never costs
    anyone their connection
    """
    async def announce(self, user_id: UUID) -> None:
        """
        Record how present a user is and tell everyone they share a room with
        """
        status = connection_manager.presence_of(user_id)
        try:
            presence = await surreal_db.set_presence(str(user_id), status)
            contacts = await surreal_db.get_contact_ids(str(user_id))
        except DatabaseError as exc:
            logger.warning("Could not update presence of %s: %s", user_id, exc)
            return
        connection_manager.send_to_users(
            contacts,
            PresenceUpdateWS(**presence.model_dump()),
        )

    async def send_contacts_to(self, user_id: UUID) -> None:
        """
        Send a user the current presence of everyone they talk to
        """
        try:
            contacts = await surreal_db.get_contact_ids(str(user_id))
            presences = await surreal_db.get_presence(contacts)
        except DatabaseError as exc:
            logger.warning("Could not read contacts of %s: %s", user_id, exc)
            return
        for presence in presences:
            connection_manager.send_to_user(
                user_id,
                PresenceUpdateWS(**presence.model_dump()),
            )


presence_service = PresenceService()
