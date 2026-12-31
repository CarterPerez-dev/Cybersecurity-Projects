"""
ⒸAngelaMos | 2025
correlation.py

Ties the log lines of a request together

The ID comes from the X-Correlation-ID header of the request, or is new
if there is none. It is bound to the log with the method and the path,
and sent back in the same header. The 500 for an error that nobody
handles is sent outside of this middleware and does not have it.

Connects to:
  factory.py - adds the middleware to the app
"""

import uuid
from collections.abc import (
    Awaitable,
    Callable,
)
import structlog
from starlette.requests import Request
from starlette.responses import Response
from starlette.middleware.base import BaseHTTPMiddleware


RequestResponseEndpoint = Callable[[Request], Awaitable[Response]]


class CorrelationIdMiddleware(BaseHTTPMiddleware):
    """
    Correlation ID to requests for distributed tracing
    """
    async def dispatch(
        self,
        request: Request,
        call_next: RequestResponseEndpoint,
    ) -> Response:
        """
        Bind the ID to the log, handle the request and return the ID in a header
        """
        correlation_id = request.headers.get("X-Correlation-ID", str(uuid.uuid4()))

        structlog.contextvars.clear_contextvars()
        structlog.contextvars.bind_contextvars(
            correlation_id = correlation_id,
            method = request.method,
            path = request.url.path,
        )

        response = await call_next(request)
        response.headers["X-Correlation-ID"] = correlation_id
        return response
