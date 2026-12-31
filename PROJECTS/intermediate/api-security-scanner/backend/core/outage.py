"""
©AngelaMos | 2026
outage.py

What a caller reads while the database is away

Every route that needs the database can meet one that is gone or that says
nothing. Without explain_outage the answer would be a 500, as if the program
had a mistake, and the log would hold a traceback for each request.

Key exports:
  register_outage_handlers() - lets explain_outage() answer on every route
  DATABASE_IS_AWAY - the text of the 503

Connects to:
  factory.py - registers the handlers
  database.py - raises both errors once its patience is over
  errors.ts - shows the text on the page
"""

import logging

from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse
from sqlalchemy.exc import OperationalError, TimeoutError as PoolTimeoutError


DATABASE_IS_AWAY = "The database cannot be reached, please try again in a moment"

logger = logging.getLogger(__name__)


async def explain_outage(request: Request, error: Exception) -> JSONResponse:
    """
    Answer that the database is the problem, and log the reason in one line
    """
    reason = " ".join(str(getattr(error, "orig", error)).split())
    logger.error("%s %s: %s", request.method, request.url.path, reason)
    return JSONResponse(
        {"detail": DATABASE_IS_AWAY},
        status.HTTP_503_SERVICE_UNAVAILABLE,
    )


def register_outage_handlers(app: FastAPI) -> None:
    """
    Explain an outage on every route
    """
    app.add_exception_handler(OperationalError, explain_outage)
    app.add_exception_handler(PoolTimeoutError, explain_outage)
