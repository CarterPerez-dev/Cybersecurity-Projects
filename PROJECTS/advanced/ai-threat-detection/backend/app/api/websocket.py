"""
©AngelaMos | 2026
websocket.py

WebSocket endpoint streaming real-time threat alerts via
Redis pub/sub relay

WS /ws/alerts subscribes to the ALERTS_CHANNEL via a
per-client Redis pubsub instance and then accepts the client,
so an open connection is one that alerts arrive on. _relay
forwards published messages as WebSocket text frames. Only
reading shows that a client has left, so _drain does that at
the same time, and _relay looks every MESSAGE_WAIT_SECONDS
whether it is done. Per-client subscribers ensure correct
multi-worker behavior

A client that leaves is no failure, and the log mentions it
at DEBUG at most. If it does so before it is accepted, the
server raises an OSError of its own and has to get it back.
If Redis cannot be used, the connection is refused or closed,
which makes the dashboard show it and try again later

Alerts contain addresses, paths, and queries. Only the
dashboard gets them, and programs that have the API key

Connects to:
  deps.py            - require_dashboard_or_api_key
  core/alerts        - ALERTS_CHANNEL constant
  core/redis_manager - redis_manager.client
"""

import asyncio
import logging
from contextlib import suppress

from fastapi import APIRouter, Depends, WebSocket, WebSocketDisconnect
from redis.asyncio.client import PubSub
from redis.exceptions import RedisError
from starlette.websockets import WebSocketState

from app.api.deps import require_dashboard_or_api_key
from app.core.alerts import ALERTS_CHANNEL
from app.core.redis_manager import redis_manager


logger = logging.getLogger(__name__)

router = APIRouter()

MESSAGE_WAIT_SECONDS = 1.0


@router.websocket("/ws/alerts", dependencies = [Depends(require_dashboard_or_api_key)])
async def ws_alerts(websocket: WebSocket) -> None:
    """
    Stream real time threat alerts to connected WebSocket clients
    via Redis pub/sub relay

    Each client gets its own Redis subscriber so this works correctly
    across multiple FastAPI workers
    """
    redis = redis_manager.client
    if redis is None:
        await websocket.close(code = 1011, reason = "Redis not available")
        return

    try:
        async with redis.pubsub() as pubsub:
            await pubsub.subscribe(ALERTS_CHANNEL)
            await websocket.accept()
            await _relay(pubsub, websocket)
    except WebSocketDisconnect:
        logger.debug("WebSocket client lost")
    except RedisError as exc:
        logger.warning("Redis cannot be used for alerts: %s", exc)
        if websocket.client_state is not WebSocketState.DISCONNECTED:
            with suppress(WebSocketDisconnect):
                await websocket.close(code = 1011, reason = "Redis not available")


async def _relay(pubsub: PubSub, websocket: WebSocket) -> None:
    """
    Pass alerts on until the client leaves
    """
    leaving = asyncio.create_task(_drain(websocket))
    try:
        while True:
            message = await pubsub.get_message(
                ignore_subscribe_messages = True,
                timeout = MESSAGE_WAIT_SECONDS,
            )
            if leaving.done():
                return
            if message is not None:
                await websocket.send_text(message["data"])
    finally:
        leaving.cancel()


async def _drain(websocket: WebSocket) -> None:
    """
    Ignore what the client sends until it closes the connection
    """
    while (await websocket.receive())["type"] != "websocket.disconnect":
        pass
