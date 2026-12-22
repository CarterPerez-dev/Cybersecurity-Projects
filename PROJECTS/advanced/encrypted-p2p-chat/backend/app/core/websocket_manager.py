"""
©AngelaMos | 2026
websocket_manager.py
"""

import asyncio
import contextlib
import logging
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from uuid import UUID

from fastapi import WebSocket
from pydantic import BaseModel

from app.config import (
    WS_CLOSE_UNAUTHENTICATED,
    WS_HEARTBEAT_INTERVAL,
    WS_MAX_CONNECTIONS_PER_USER,
)
from app.core.dependencies import user_for_session
from app.models.Base import async_session_maker
from app.models.User import User
from app.schemas.websocket import ErrorMessageWS, WSHeartbeat


logger = logging.getLogger(__name__)


@dataclass(eq = False)
class Connection:
    """
    One open socket and the session that authorized it
    """
    websocket: WebSocket
    user_id: UUID
    username: str
    session_token: str
    heartbeat: asyncio.Task[None] | None = field(default = None, repr = False)

    async def send(self, message: BaseModel) -> None:
        """
        Send one message as JSON, ignoring a socket that is already gone

        The endpoint reading from the socket notices the same failure and
        does the cleanup, so there is nothing for a sender to handle
        """
        try:
            await self.websocket.send_json(message.model_dump(mode = "json"))
        except Exception as exc:
            logger.info("Could not reach a socket of %s: %s", self.user_id, exc)

    async def send_error(
        self,
        error_code: str,
        error_message: str,
        temp_id: str | None = None,
    ) -> None:
        """
        Say that something this client asked for did not happen
        """
        await self.send(
            ErrorMessageWS(
                error_code = error_code,
                error_message = error_message,
                details = {"temp_id": temp_id} if temp_id else None,
                timestamp = datetime.now(UTC),
            )
        )

    async def end_session(self) -> None:
        """
        Close the socket because its session is no longer valid
        """
        with contextlib.suppress(Exception):
            await self.websocket.close(
                code = WS_CLOSE_UNAUTHENTICATED,
                reason = "Session ended",
            )


class ConnectionManager:
    """
    Knows which sockets each user has open
    """
    def __init__(self) -> None:
        """
        Initialize connection manager with empty connection pool
        """
        self.connections: dict[UUID, list[Connection]] = {}

    async def connect(
        self,
        websocket: WebSocket,
        user: User,
        session_token: str,
    ) -> Connection | None:
        """
        Register an accepted socket, or refuse it when the user already
        has as many as one account may hold
        """
        connection = Connection(websocket, user.id, user.username, session_token)

        if len(self.connections.get(user.id, [])) >= WS_MAX_CONNECTIONS_PER_USER:
            logger.warning("User %s is at the connection limit", user.id)
            await connection.send_error(
                "max_connections",
                f"Maximum {WS_MAX_CONNECTIONS_PER_USER} connections per user",
            )
            await websocket.close()
            return None

        self.connections.setdefault(user.id, []).append(connection)
        connection.heartbeat = asyncio.create_task(self._heartbeat(connection))
        logger.info("User %s connected", user.id)
        return connection

    def disconnect(self, connection: Connection) -> None:
        """
        Forget a socket whose endpoint has finished
        """
        if connection.heartbeat is not None:
            connection.heartbeat.cancel()

        remaining = self.connections.get(connection.user_id, [])
        if connection in remaining:
            remaining.remove(connection)
        if not remaining:
            self.connections.pop(connection.user_id, None)
        logger.info("User %s disconnected", connection.user_id)

    def is_user_connected(self, user_id: UUID) -> bool:
        """
        Check if user has any active connections
        """
        return user_id in self.connections

    async def send_to_user(self, user_id: UUID, message: BaseModel) -> None:
        """
        Send a message to every socket a user has open
        """
        for connection in list(self.connections.get(user_id, [])):
            await connection.send(message)

    async def send_to_users(
        self,
        user_ids: Iterable[str],
        message: BaseModel,
    ) -> None:
        """
        Send a message to several users given by their string ids
        """
        for user_id in user_ids:
            await self.send_to_user(UUID(user_id), message)

    async def end_session(self, session_token: str) -> None:
        """
        Close every socket that a signed-out session opened
        """
        bound = [
            connection for connections in self.connections.values()
            for connection in connections if connection.session_token == session_token
        ]
        for connection in bound:
            await connection.end_session()

    async def _heartbeat(self, connection: Connection) -> None:
        """
        Ping the client, and close its socket once its session has
        expired, been signed out, or belongs to a deactivated account
        """
        while True:
            await asyncio.sleep(WS_HEARTBEAT_INTERVAL)
            try:
                async with async_session_maker() as session:
                    user = await user_for_session(session, connection.session_token)
            except Exception as exc:
                logger.warning("Could not recheck a session: %s", exc)
                continue
            if user is None:
                await connection.end_session()
                return
            await connection.send(WSHeartbeat(timestamp = datetime.now(UTC)))


connection_manager = ConnectionManager()
