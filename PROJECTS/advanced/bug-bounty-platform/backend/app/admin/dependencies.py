"""
ⒸAngelaMos | 2026
dependencies.py

Provides the AdminService to routes

A route that declares a parameter as AdminServiceDep gets a service that
works with the session of the request.

Connects to:
  service.py - creates AdminService
  core/dependencies.py - gets the session as DBSession
  routes.py - declares its parameters with AdminServiceDep
"""

from typing import Annotated

from fastapi import Depends

from core.dependencies import DBSession
from .service import AdminService


def get_admin_service(db: DBSession) -> AdminService:
    """
    Dependency to inject AdminService instance
    """
    return AdminService(db)


AdminServiceDep = Annotated[AdminService, Depends(get_admin_service)]
