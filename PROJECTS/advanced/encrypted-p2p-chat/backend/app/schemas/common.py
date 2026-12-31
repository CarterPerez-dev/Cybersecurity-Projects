"""
©AngelaMos | 2026
common.py

Responses of the routes / and /health

RootResponse has the name, version and environment of the app. HealthResponse
says for each database whether it answered.

Connects to:
  factory.py - defines both routes
"""

from pydantic import BaseModel


class RootResponse(BaseModel):
    """
    Root endpoint response schema
    """
    app: str
    version: str
    status: str
    environment: str


class HealthResponse(BaseModel):
    """
    Health of the service and of each database it depends on
    """
    status: str
    services: dict[str, bool]
