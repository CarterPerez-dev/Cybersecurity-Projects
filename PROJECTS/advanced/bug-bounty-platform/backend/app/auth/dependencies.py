"""
ⒸAngelaMos | 2025
dependencies.py

Provides the AuthService to routes

A route that declares a parameter as AuthServiceDep gets a service that
works with the session of the request.

Connects to:
  service.py - creates AuthService
  core/dependencies.py - gets the session as DBSession
  routes.py - declares its parameters with AuthServiceDep
"""

from typing import Annotated

from fastapi import Depends

from core.dependencies import DBSession
from .service import AuthService


def get_auth_service(db: DBSession) -> AuthService:
    """
    Dependency to inject AuthService instance
    """
    return AuthService(db)


AuthServiceDep = Annotated[AuthService, Depends(get_auth_service)]
