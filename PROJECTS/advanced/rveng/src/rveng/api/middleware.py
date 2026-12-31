"""
©AngelaMos | 2026
middleware.py

ASGI middleware that limits the size of a request body

Nothing uses it. The limit of the API is max_body_size on the router in
routes.py, and FastAPI enforces that one. BodySizeLimitMiddleware answers with
413 if Content-Length is over the limit. A body that turns out to be too large
while it is read gets no such answer: the app is told that the client hung up.
"""

import json

from starlette.types import ASGIApp, Message, Receive, Scope, Send


CONTENT_LENGTH = b"content-length"
PAYLOAD_TOO_LARGE = 413


class BodySizeLimitMiddleware:
    """
    Reject request bodies larger than a byte cap before they are parsed
    """
    def __init__(self, app: ASGIApp, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        if self._declared_length(scope) > self.max_bytes:
            await self._reject(send)
            return
        await self.app(scope, self._bounded(receive), send)

    def _declared_length(self, scope: Scope) -> int:
        """
        Read Content-Length, as 0 if it is missing or not a number
        """
        for key, value in scope.get("headers", []):
            if key.lower() == CONTENT_LENGTH:
                try:
                    return int(value)
                except ValueError:
                    return 0
        return 0

    def _bounded(self, receive: Receive) -> Receive:
        """
        Wrap receive so that a body over the limit ends in a disconnect
        """
        seen = 0

        async def bounded_receive() -> Message:
            """
            Pass a message on and count the bytes of the body in it
            """
            nonlocal seen
            message = await receive()
            if message["type"] == "http.request":
                seen += len(message.get("body", b""))
                if seen > self.max_bytes:
                    return {"type": "http.disconnect"}
            return message

        return bounded_receive

    async def _reject(self, send: Send) -> None:
        """
        Answer with 413 instead of calling the app
        """
        body = json.dumps({"detail": "request body too large"}).encode()
        await send(
            {
                "type":
                "http.response.start",
                "status":
                PAYLOAD_TOO_LARGE,
                "headers": [
                    (b"content-type",
                     b"application/json"),
                    (b"content-length",
                     str(len(body)).encode()),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})
