"""
ⒸAngelaMos | 2025
correlation.py

Ties the log lines of a request together

The ID comes from the X-Correlation-ID header of the request, or is new
if there is none. It is bound to the log with the method and the path,
and sent back in the same header. An error that nobody handles skips the
last step, so the ID is in the state of the request for factory.py too.

Connects to:
  constants.py - CORRELATION_ID_HEADER, passed on by config.py
  factory.py - adds the middleware, and the ID to the answer for a 500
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

from config import CORRELATION_ID_HEADER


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
        correlation_id = request.headers.get(CORRELATION_ID_HEADER, str(uuid.uuid4()))
        request.state.correlation_id = correlation_id

        structlog.contextvars.clear_contextvars()
        structlog.contextvars.bind_contextvars(
            correlation_id = correlation_id,
            method = request.method,
            path = request.url.path,
        )

        response = await call_next(request)
        response.headers[CORRELATION_ID_HEADER] = correlation_id
        return response
