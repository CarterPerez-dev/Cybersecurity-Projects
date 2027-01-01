#!/usr/bin/env -S uv run --script
"""
©AngelaMos | 2026
ws_echo_server.py

WebSocket Echo Server for Aenebris testing

Listens on port 48204. It answers ping with pong, time with the current time and info
with a few facts about the connection. Any other message comes back in a JSON object
together with its length. uv run installs what the script block below asks for.

Connects to:
  config_ws_sse.yaml - has port 48204 as ws-backend
  test_client.py - sends it ping, a text and time through the proxy
  justfile - `just ws-sse` starts it beside the proxy, `just ws-server` alone
"""

# /// script
# requires-python = ">=3.11"
# dependencies = [
#     "websockets>=15.0",
# ]
# ///

import asyncio
import json
from datetime import datetime

import websockets


async def echo_handler(websocket):
    """
    Answer the messages of one client until it disconnects
    """
    client_addr = websocket.remote_address
    print(f"[WS] Client connected: {client_addr}")

    try:
        async for message in websocket:
            print(f"[WS] Received from {client_addr}: {message[:100]}...")

            if message == "ping":
                await websocket.send("pong")
            elif message == "time":
                await websocket.send(datetime.now().isoformat())
            elif message == "info":
                info = {
                    "server": "Aenebris WebSocket Test Server",
                    "client": str(client_addr),
                    "protocol": "WebSocket",
                    "timestamp": datetime.now().isoformat()
                }
                await websocket.send(json.dumps(info))
            else:
                response = {
                    "echo": message,
                    "length": len(message),
                    "timestamp": datetime.now().isoformat()
                }
                await websocket.send(json.dumps(response))

    except websockets.exceptions.ConnectionClosed as e:
        print(f"[WS] Client {client_addr} disconnected: {e.code} {e.reason}")


async def main():
    """
    Serve WebSockets on port 48204 until the program is stopped
    """
    port = 48204
    async with websockets.serve(echo_handler, "localhost", port):
        print(f"WebSocket echo server running on ws://localhost:{port}")
        print("Commands: 'ping' -> 'pong', 'time' -> timestamp, 'info' -> server info")
        print("Other messages are echoed back as JSON")
        await asyncio.Future()


if __name__ == "__main__":
    asyncio.run(main())
