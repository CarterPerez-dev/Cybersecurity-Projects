"""
ⒸAngelaMos | 2025
common_schemas.py

Responses of the root route and the health checks

The routes that belong to no module answer with these. A detailed check
reports degraded as soon as the database or Redis fails, and redis stays
null if no Redis is configured.

Key exports:
  AppInfoResponse - name, version, environment and docs address
  HealthResponse - says that the backend is running
  HealthDetailedResponse - adds the database and Redis

Connects to:
  base_schema.py - inherits BaseSchema
  factory.py, health_routes.py - the routes that answer with them
"""

from config import HealthStatus
from .base_schema import BaseSchema


class HealthResponse(BaseSchema):
    """
    Health check response
    """
    status: HealthStatus
    environment: str
    version: str


class HealthDetailedResponse(HealthResponse):
    """
    Detailed health check with component status
    """
    database: HealthStatus
    redis: HealthStatus | None = None


class AppInfoResponse(BaseSchema):
    """
    Root endpoint response with API information
    """
    name: str
    version: str
    environment: str
    docs_url: str | None
