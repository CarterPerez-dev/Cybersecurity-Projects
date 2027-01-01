"""
©AngelaMos | 2026
alert.py

Pydantic schemas for the alerts endpoints

Defines AlertStatusUpdate for status transitions and AlertQueryParams
for paginated alert listing with optional status and severity filters.

Key exports:
  AlertStatusUpdate - status transition request
  AlertQueryParams - listing filters with pagination

Connects to:
  models/Alert.py - imports AlertStatus for the status field
  schemas/common.py - extends Body and Page
  routes/alerts.py - passed to S()
"""

from app.models.Alert import AlertStatus
from app.schemas.common import Body, Page


class AlertStatusUpdate(Body):
    """
    Schema for transitioning an alert to a new status
    """
    status: AlertStatus
    notes: str | None = None


class AlertQueryParams(Page):
    """
    Filters for listing alerts
    """
    status: str | None = None
    severity: str | None = None
