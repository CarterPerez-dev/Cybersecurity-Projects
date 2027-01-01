"""
ⒸAngelaMos | 2025
dependencies.py

Provides the ReportService to routes

A route that declares a parameter as ReportServiceDep gets a service that
works with the session of the request.

Connects to:
  service.py - creates ReportService
  core/dependencies.py - gets the session as DBSession
  routes.py - declares its parameters with ReportServiceDep
"""

from typing import Annotated

from fastapi import Depends

from core.dependencies import DBSession
from .service import ReportService


def get_report_service(db: DBSession) -> ReportService:
    """
    Dependency to inject ReportService instance
    """
    return ReportService(db)


ReportServiceDep = Annotated[ReportService, Depends(get_report_service)]
