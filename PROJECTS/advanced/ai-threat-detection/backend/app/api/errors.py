"""
©AngelaMos | 2026
errors.py

What a caller reads when PostgreSQL or Redis is the problem

Every route that needs PostgreSQL can meet one that is gone or
too slow. Without explain_outage, the caller would get a 500
that says nothing, and would look for the mistake in the
request. 503 says that a server cannot be reached, 504 that
PostgreSQL did not finish in time. The detail is a sentence
for people, which the dashboard shows as it is

Connects to:
  core/database      - DatabaseTooSlowError
  factory.py         - registers explain_outage for all routes,
                        and for the errors of both servers
"""

from fastapi import Request, status
from fastapi.responses import JSONResponse

from app.core.database import DatabaseTooSlowError


async def explain_outage(_request: Request, exc: Exception) -> JSONResponse:
    """
    Answer with the reason, and with a status that asks to try again later
    """
    code = status.HTTP_503_SERVICE_UNAVAILABLE
    if isinstance(exc, DatabaseTooSlowError):
        code = status.HTTP_504_GATEWAY_TIMEOUT
    return JSONResponse({"detail": str(exc)}, code)
