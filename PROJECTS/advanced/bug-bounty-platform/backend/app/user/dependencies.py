"""
ⒸAngelaMos | 2025
dependencies.py

Provides the UserService to routes

A route that declares a parameter as UserServiceDep gets a service that
works with the session of the request.

Connects to:
  service.py - creates UserService
  core/dependencies.py - gets the session as DBSession
  routes.py, auth/routes.py, admin/routes.py - declare parameters with UserServiceDep
"""

from typing import Annotated

from fastapi import Depends

from core.dependencies import DBSession
from .service import UserService


def get_user_service(db: DBSession) -> UserService:
    """
    Dependency to inject UserService instance
    """
    return UserService(db)


UserServiceDep = Annotated[UserService, Depends(get_user_service)]
