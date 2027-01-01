"""
©AngelaMos | 2026
websocket_manager.py

Keeps the open sockets of every user and writes to them

Connection.send() only puts a message into the outbox. The transmit() task of
that connection does the writing, so a client that stopped reading holds up
nobody else. If a message has waited for 30 seconds, the connection is given up.
The open sockets are known in memory only, so the app runs as a single process.

Key exports:
  Connection - One socket with its user, session, outbox and throttle
  connection_manager - Finds the sockets of a user and works out their presence

Connects to:
  websocket.py (api) - runs transmit() and keep_alive() for each connection, and
    says what is done after each ping
  message_service.py, presence_service.py, websocket_service.py - send to users
  rooms.py (api) - sends a new room to the invited person
  auth.py (api) - closes the sockets of a session that signs out
  dependencies.py - keep_alive() looks the session up again
  outage.py - ends that lookup if a database does not answer
  throttle.py - says how long a client that sends too much has to wait
"""

import asyncio
import logging
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from uuid import UUID

from fastapi import WebSocket
from pydantic import BaseModel

from app.config import (
    WS_BURST,
    WS_CLOSE_NORMAL,
    WS_CLOSE_UNAUTHENTICATED,
    WS_HEARTBEAT_INTERVAL,
    WS_MAX_CONNECTIONS_PER_USER,
    WS_MESSAGES_PER_SECOND,
    WS_SEND_TIMEOUT_SECONDS,
)
from app.core.dependencies import user_for_session
from app.core.enums import PresenceStatus
from app.core.outage import answered_in_time
from app.core.throttle import Throttle
from app.models.Base import async_session_maker
from app.schemas.websocket import ErrorMessageWS, WSHeartbeat


logger = logging.getLogger(__name__)


@dataclass(frozen = True)
class CloseRequest:
    """
    An instruction to close a socket, queued behind its last messages
    """
    code: int
    reason: str


type Outbox = asyncio.Queue[tuple[float, BaseModel | CloseRequest]]


@dataclass(eq = False)
class Connection:
    """
    One open socket, the session that authorized it, and what is still
    waiting to be sent through it
    """
    websocket: WebSocket
    user_id: UUID
    username: str
    session_token: str
    status: PresenceStatus = PresenceStatus.ONLINE
    outbox: Outbox = field(default_factory = asyncio.Queue, repr = False)
    throttle: Throttle = field(
        default_factory = lambda: Throttle(WS_BURST, WS_MESSAGES_PER_SECOND),
        repr = False,
    )

    def _queue(self, message: BaseModel | CloseRequest) -> None:
        """
        Add to the outbox with a deadline that counts from now, so a client
        that reads slowly cannot build up a backlog
        """
        now = asyncio.get_running_loop().time()
        self.outbox.put_nowait((now + WS_SEND_TIMEOUT_SECONDS, message))

    def send(self, message: BaseModel) -> None:
        """
        Queue one message for the client

        Writing to a client that has stopped reading waits without end,
        so callers, who are usually serving somebody else, only queue
        """
        self._queue(message)

    def send_error(
        self,
        error_code: str,
        error_message: str,
        temp_id: str | None = None,
    ) -> None:
        """
        Say that something this client asked for did not happen
        """
        self.send(
            ErrorMessageWS(
                error_code = error_code,
                error_message = error_message,
                details = {"temp_id": temp_id} if temp_id else None,
                timestamp = datetime.now(UTC),
            )
        )

    def close(self, code: int = WS_CLOSE_NORMAL, reason: str = "") -> None:
        """
        Close the socket once everything queued before this is sent
        """
        self._queue(CloseRequest(code, reason))

    async def pace(self) -> None:
        """
        Make a client that keeps talking wait before it is heard again

        Nothing is refused, so a hundred read receipts sent at once all
        count, and what the client sends meanwhile waits on its own side
        """
        await asyncio.sleep(self.throttle.delay(asyncio.get_running_loop().time()))

    async def transmit(self) -> None:
        """
        Send what is queued until the socket is closed, gone or too slow

        The server's ping timeout does not end a stalled socket, because
        closing one waits for the same buffer that is not moving
        """
        try:
            while True:
                deadline, message = await self.outbox.get()
                async with asyncio.timeout_at(deadline):
                    if isinstance(message, CloseRequest):
                        await self.websocket.close(message.code, message.reason)
                        return
                    await self.websocket.send_json(message.model_dump(mode = "json"))
        except TimeoutError:
            logger.warning("Dropping a socket of %s that fell behind", self.user_id)
        except Exception as exc:
            logger.info("Could not reach a socket of %s: %s", self.user_id, exc)


class ConnectionManager:
    """
    Knows which sockets each user has open
    """
    def __init__(self) -> None:
        """
        Initialize connection manager with empty connection pool
        """
        self.connections: dict[UUID, list[Connection]] = {}

    def connect(self, connection: Connection) -> bool:
        """
        Register a socket, unless its user already has as many as one
        account may hold
        """
        user_id = connection.user_id
        if len(self.connections.get(user_id, [])) >= WS_MAX_CONNECTIONS_PER_USER:
            logger.warning("User %s is at the connection limit", user_id)
            return False

        self.connections.setdefault(user_id, []).append(connection)
        logger.info("User %s connected", user_id)
        return True

    def disconnect(self, connection: Connection) -> None:
        """
        Forget a socket whose endpoint has finished
        """
        remaining = self.connections.get(connection.user_id, [])
        if connection in remaining:
            remaining.remove(connection)
        if not remaining:
            self.connections.pop(connection.user_id, None)
        logger.info("User %s disconnected", connection.user_id)

    def presence_of(self, user_id: UUID) -> PresenceStatus:
        """
        Presence of a user across all of their tabs

        One tab in front of them makes them online, however many others
        are hidden
        """
        statuses = {
            connection.status
            for connection in self.connections.get(user_id, [])
        }
        return next(
            (status for status in PresenceStatus if status in statuses),
            PresenceStatus.OFFLINE,
        )

    def send_to_user(self, user_id: UUID, message: BaseModel) -> None:
        """
        Send a message to every socket a user has open
        """
        for connection in self.connections.get(user_id, []):
            connection.send(message)

    def send_to_users(self, user_ids: Iterable[str], message: BaseModel) -> None:
        """
        Send a message to several users given by their string ids
        """
        for user_id in user_ids:
            self.send_to_user(UUID(user_id), message)

    def end_session(self, session_token: str) -> None:
        """
        Close every socket that a signed-out session opened
        """
        for connections in self.connections.values():
            for connection in connections:
                if connection.session_token == session_token:
                    connection.close(WS_CLOSE_UNAUTHENTICATED, "Session ended")

    async def keep_alive(
        self,
        connection: Connection,
        after_ping: Callable[[],
                             Awaitable[None]],
    ) -> None:
        """
        Ping the client, and close its socket once its session has
        expired, been signed out, or belongs to a deactivated account
        """
        while True:
            await asyncio.sleep(WS_HEARTBEAT_INTERVAL)
            try:
                async with answered_in_time(), async_session_maker() as session:
                    user = await user_for_session(session, connection.session_token)
            except Exception as exc:
                logger.warning("Could not recheck a session: %s", exc)
                continue
            if user is None:
                connection.close(WS_CLOSE_UNAUTHENTICATED, "Session ended")
                return
            connection.send(WSHeartbeat(timestamp = datetime.now(UTC)))
            await after_ping()


connection_manager = ConnectionManager()
