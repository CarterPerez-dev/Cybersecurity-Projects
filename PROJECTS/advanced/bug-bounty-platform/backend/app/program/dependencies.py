"""
ⒸAngelaMos | 2025
dependencies.py

Provides the ProgramService to routes

A route that declares a parameter as ProgramServiceDep gets a service
that works with the session of the request.

Connects to:
  service.py - creates ProgramService
  core/dependencies.py - gets the session as DBSession
  routes.py - declares its parameters with ProgramServiceDep
"""

from typing import Annotated

from fastapi import Depends

from core.dependencies import DBSession
from .service import ProgramService


def get_program_service(db: DBSession) -> ProgramService:
    """
    Dependency to inject ProgramService instance
    """
    return ProgramService(db)


ProgramServiceDep = Annotated[ProgramService, Depends(get_program_service)]
