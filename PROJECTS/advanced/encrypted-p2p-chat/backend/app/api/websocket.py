"""
©AngelaMos | 2026
websocket.py
"""

import json
import logging

from fastapi import (
    APIRouter,
    WebSocket,
    WebSocketDisconnect,
)

from app.config import (
    SESSION_COOKIE_NAME,
    WS_CLOSE_FORBIDDEN_ORIGIN,
    WS_CLOSE_UNAUTHENTICATED,
    settings,
)
from app.core.dependencies import user_for_session
from app.core.enums import PresenceStatus
from app.core.websocket_manager import connection_manager
from app.models.Base import async_session_maker
from app.services.presence_service import presence_service
from app.services.websocket_service import websocket_service


logger = logging.getLogger(__name__)

router = APIRouter(prefix = "/ws", tags = ["websocket"])


@router.websocket("")
async def websocket_endpoint(websocket: WebSocket) -> None:
    """
    Main WebSocket endpoint authenticated via the session cookie

    Browsers attach cookies to a WebSocket opened by any page and CORS
    does not apply to it, so the Origin header is what stops another
    site from reading a signed-in user's messages
    """
    if websocket.headers.get("origin") not in settings.allowed_origins:
        await websocket.close(code = WS_CLOSE_FORBIDDEN_ORIGIN)
        return

    await websocket.accept()
    token = websocket.cookies.get(SESSION_COOKIE_NAME, "")
    async with async_session_maker() as session:
        user = await user_for_session(session, token)
    if user is None:
        await websocket.close(
            code = WS_CLOSE_UNAUTHENTICATED,
            reason = "Not authenticated",
        )
        return

    connection = await connection_manager.connect(websocket, user, token)
    if connection is None:
        return

    try:
        await presence_service.announce(user.id, PresenceStatus.ONLINE)
        await presence_service.send_contacts_to(user.id)
        while True:
            try:
                message = json.loads(await websocket.receive_text())
            except (ValueError, KeyError):
                message = None
            await websocket_service.route_message(connection, message)
    except (WebSocketDisconnect, RuntimeError) as exc:
        logger.debug("Socket of %s ended: %r", user.id, exc)
    finally:
        connection_manager.disconnect(connection)
        if not connection_manager.is_user_connected(user.id):
            await presence_service.announce(user.id, PresenceStatus.OFFLINE)
