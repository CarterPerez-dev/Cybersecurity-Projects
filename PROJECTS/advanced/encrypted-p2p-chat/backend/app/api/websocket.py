"""
©AngelaMos | 2026
websocket.py

The WebSocket endpoint at /ws

A connection from the page of another site is refused right away. One without a
valid session, or one more than a user may have, is accepted and closed again,
so that the browser learns the reason. The same happens while the session cannot
be looked up, and the browser tries again later. For all others, reading, writing
and heartbeats run side by side. When the client leaves or can no longer be
written to, the socket is dropped and the contacts are sent the new presence.

Connects to:
  websocket_manager.py - Connection, and the list of open sockets
  websocket_service.py - route_message() acts on each message
  presence_service.py - sends presence when a socket opens or ends, and after a
    ping what could not be sent while SurrealDB was away
  dependencies.py - user_for_session() checks the cookie
  outage.py - ends that check if a database does not answer
  websocket-manager.ts - the other end, in the browser
"""

import asyncio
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
    WS_CLOSE_TRY_AGAIN_LATER,
    WS_CLOSE_UNAUTHENTICATED,
    WS_MAX_CONNECTIONS_PER_USER,
    settings,
)
from app.core.dependencies import user_for_session
from app.core.exceptions import DatabaseUnavailableError
from app.core.outage import answered_in_time
from app.core.websocket_manager import Connection, connection_manager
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
    try:
        async with answered_in_time(), async_session_maker() as session:
            user = await user_for_session(session, token)
    except DatabaseUnavailableError as exc:
        logger.error("Could not check the session of a new socket: %s", exc)
        await websocket.close(
            code = WS_CLOSE_TRY_AGAIN_LATER,
            reason = exc.public_message,
        )
        return
    if user is None:
        await websocket.close(
            code = WS_CLOSE_UNAUTHENTICATED,
            reason = "Not authenticated",
        )
        return

    connection = Connection(websocket, user.id, user.username, token)
    if not connection_manager.connect(connection):
        connection.send_error(
            "max_connections",
            f"This account has {WS_MAX_CONNECTIONS_PER_USER} open connections already. "
            "Close another tab or wait, this one keeps trying",
        )
        connection.close()
        await connection.transmit()
        return

    try:
        await _serve(connection)
    except (WebSocketDisconnect, RuntimeError) as exc:
        logger.debug("Socket of %s ended: %r", user.id, exc)
    finally:
        connection_manager.disconnect(connection)
        await presence_service.announce(user.id)


async def _serve(connection: Connection) -> None:
    """
    Run both directions of a socket until either of them ends
    """
    transmitting = asyncio.create_task(connection.transmit())
    keeping_alive = asyncio.create_task(
        connection_manager.keep_alive(connection,
                                      presence_service.catch_up)
    )
    try:
        await presence_service.announce(connection.user_id)
        await presence_service.send_contacts_to(connection.user_id)
        await _listen(connection, transmitting)
    finally:
        transmitting.cancel()
        keeping_alive.cancel()


async def _listen(connection: Connection, transmitting: asyncio.Task[None]) -> None:
    """
    Act on what the client sends for as long as it can be answered

    A client that stopped reading never hangs up, so waiting for it to
    do so would hold its place among the user's connections forever
    """
    while True:
        receiving = asyncio.create_task(connection.websocket.receive_text())
        await asyncio.wait(
            {receiving,
             transmitting},
            return_when = asyncio.FIRST_COMPLETED,
        )
        if not receiving.done():
            receiving.cancel()
            return

        try:
            message = json.loads(receiving.result())
        except (ValueError, KeyError):
            message = None
        await websocket_service.route_message(connection, message)
        await connection.pace()
