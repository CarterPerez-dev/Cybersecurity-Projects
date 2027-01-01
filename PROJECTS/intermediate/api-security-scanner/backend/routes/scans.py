"""
©AngelaMos | 2025
scans.py

Scan routes - create, retrieve, and manage security scans

The handlers block, so they are plain functions: FastAPI runs those in its
thread pool, an async handler would stop every other request

Key exports:
  router - the four routes under /scans, all of them need a login
  limiter - counts per client and path, so each scan ID has its own limit

Connects to:
  scan_service.py - ScanService runs scans and checks who owns one
  dependencies.py - get_current_user() turns away whoever is not logged in
  scan_schemas.py - bodies of requests and answers
  config.py - rate limits, page sizes, and the largest ID
  routes/__init__.py - hands the router to factory.py as scans_router
"""

from fastapi import (
    APIRouter,
    Depends,
    Path,
    Query,
    Request,
    status,
)
from slowapi import Limiter
from slowapi.util import get_remote_address
from sqlalchemy.orm import Session

from config import POSTGRES_MAX_INTEGER, settings
from core.database import get_db
from core.dependencies import get_current_user
from schemas.scan_schemas import (
    ScanRequest,
    ScanResponse,
)
from schemas.user_schemas import UserResponse
from services.scan_service import ScanService


router = APIRouter(prefix = "/scans", tags = ["scans"])
limiter = Limiter(key_func = get_remote_address)


@router.post(
    "/",
    response_model = ScanResponse,
    status_code = status.HTTP_201_CREATED,
)
@limiter.limit(settings.API_RATE_LIMIT_SCAN)
def create_scan(
    request: Request,
    scan_request: ScanRequest,
    db: Session = Depends(get_db),
    current_user: UserResponse = Depends(get_current_user),
) -> ScanResponse:
    """
    Create and execute a new security scan
    """
    return ScanService.run_scan(db, current_user.id, scan_request)


@router.get(
    "/",
    response_model = list[ScanResponse],
    status_code = status.HTTP_200_OK,
)
@limiter.limit(settings.API_RATE_LIMIT_DEFAULT)
def get_user_scans(
    request: Request,
    skip: int = Query(
        default = 0,
        ge = 0,
        le = POSTGRES_MAX_INTEGER,
    ),
    limit: int = Query(
        default = settings.DEFAULT_PAGINATION_LIMIT,
        ge = 1,
        le = settings.MAX_PAGINATION_LIMIT,
    ),
    db: Session = Depends(get_db),
    current_user: UserResponse = Depends(get_current_user),
) -> list[ScanResponse]:
    """
    Get all scans for the authenticated user
    """
    return ScanService.get_user_scans(db, current_user.id, skip, limit)


@router.get(
    "/{scan_id}",
    response_model = ScanResponse,
    status_code = status.HTTP_200_OK,
)
@limiter.limit(settings.API_RATE_LIMIT_DEFAULT)
def get_scan(
    request: Request,
    scan_id: int = Path(
        ge = 1,
        le = POSTGRES_MAX_INTEGER,
    ),
    db: Session = Depends(get_db),
    current_user: UserResponse = Depends(get_current_user),
) -> ScanResponse:
    """
    Get a specific scan by ID
    """
    return ScanService.get_scan_by_id(db, scan_id, current_user.id)


@router.delete(
    "/{scan_id}",
    status_code = status.HTTP_204_NO_CONTENT,
)
@limiter.limit(settings.API_RATE_LIMIT_DEFAULT)
def delete_scan(
    request: Request,
    scan_id: int = Path(
        ge = 1,
        le = POSTGRES_MAX_INTEGER,
    ),
    db: Session = Depends(get_db),
    current_user: UserResponse = Depends(get_current_user),
) -> None:
    """
    Delete a scan by ID
    """
    ScanService.delete_scan(db, scan_id, current_user.id)
