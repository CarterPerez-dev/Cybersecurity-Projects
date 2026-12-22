"""
©AngelaMos | 2026
common.py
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
