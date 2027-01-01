#!/usr/bin/env -S uv run --script
"""
©AngelaMos | 2026
test_client.py

Test client for WebSocket and SSE through Aenebris proxy

Runs both at the same time against one listener and exits with 1 if one of them fails.
Host and port can be given as arguments, the default is localhost and 8081. uv run
installs what the script block below asks for.

Tests:
  test_websocket - ping, an echo as JSON and the time over /ws
  test_sse - opens /events and prints the first three events

Connects to:
  ws_echo_server.py, sse_server.py - the servers behind the proxy
  config_ws_sse.yaml - has the routes to both
  justfile - `just ws-test` runs it while `just ws-sse` is up
"""

# /// script
# requires-python = ">=3.11"
# dependencies = [
#     "httpx>=0.28",
#     "websockets>=15.0",
# ]
# ///

import asyncio
import json
import sys

import httpx
import websockets


async def test_websocket(host = "localhost", port = 8081):
    uri = f"ws://{host}:{port}/ws"
    print(f"\n[TEST] WebSocket: {uri}")

    try:
        async with websockets.connect(uri) as ws:
            print("[OK] WebSocket connected")

            await ws.send("ping")
            response = await ws.recv()
            assert response == "pong", f"Expected 'pong', got '{response}'"
            print(f"[OK] ping -> {response}")

            await ws.send("Hello Aenebris!")
            response = await ws.recv()
            data = json.loads(response)
            assert data["echo"] == "Hello Aenebris!"
            print(f"[OK] echo -> {data}")

            await ws.send("time")
            response = await ws.recv()
            print(f"[OK] time -> {response}")

            print("[PASS] WebSocket test passed!")
            return True

    except Exception as e:
        print(f"[FAIL] WebSocket error: {e}")
        return False


async def test_sse(host = "localhost", port = 8081):
    url = f"http://{host}:{port}/events"
    print(f"\n[TEST] SSE: {url}")

    try:
        async with httpx.AsyncClient() as client:
            async with client.stream("GET",
                                     url,
                                     headers = {"Host": "sse.localhost"}) as response:
                print(f"[OK] SSE connected, status: {response.status_code}")
                print(f"[OK] Content-Type: {response.headers.get('content-type')}")

                count = 0
                async for line in response.aiter_lines():
                    if line.startswith("data:"):
                        data = json.loads(line[5 :].strip())
                        print(f"[OK] Event: {data}")
                        count += 1
                        if count >= 3:
                            break

                print("[PASS] SSE test passed!")
                return True

    except Exception as e:
        print(f"[FAIL] SSE error: {e}")
        return False


async def test_both_simultaneously(host = "localhost", port = 8081):
    print("\n[TEST] Running WebSocket + SSE simultaneously...")

    ws_task = asyncio.create_task(test_websocket(host, port))
    sse_task = asyncio.create_task(test_sse(host, port))

    ws_ok, sse_ok = await asyncio.gather(ws_task, sse_task, return_exceptions = True)

    if isinstance(ws_ok, Exception):
        print(f"[FAIL] WebSocket: {ws_ok}")
        ws_ok = False
    if isinstance(sse_ok, Exception):
        print(f"[FAIL] SSE: {sse_ok}")
        sse_ok = False

    if ws_ok and sse_ok:
        print("\n" + "=" * 50)
        print("[SUCCESS] Both WebSocket AND SSE work simultaneously!")
        print("          nginx's conflict has been SOLVED!")
        print("=" * 50)
        return True
    else:
        print("\n[PARTIAL] Some tests failed")
        return False


if __name__ == "__main__":
    host = sys.argv[1] if len(sys.argv) > 1 else "localhost"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 8081

    print("=" * 50)
    print("Aenebris WebSocket + SSE Test Suite")
    print("=" * 50)
    print(f"Target: {host}:{port}")

    sys.exit(0 if asyncio.run(test_both_simultaneously(host, port)) else 1)
