"""
ⒸAngelaMos | 2026
dependencies.py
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
