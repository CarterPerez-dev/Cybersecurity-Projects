"""
©AngelaMos | 2025
auth.py

Authentication routes

The handlers block, so they are plain functions: FastAPI runs those in its
thread pool, an async handler would stop every other request

Key exports:
  router - POST /auth/register and POST /auth/login

Connects to:
  auth_service.py - AuthService does the work
  user_schemas.py - bodies of requests and answers
  rate_limit.py - counts the requests of each client
  config.py - API_RATE_LIMIT_REGISTER and API_RATE_LIMIT_LOGIN
  routes/__init__.py - hands the router to factory.py as auth_router
"""

from fastapi import (
    APIRouter,
    Depends,
    Request,
    status,
)
from sqlalchemy.orm import Session

from config import settings
from core.database import get_db
from core.rate_limit import limiter
from schemas.user_schemas import (
    TokenResponse,
    UserCreate,
    UserLogin,
    UserResponse,
)
from services.auth_service import AuthService


router = APIRouter(prefix = "/auth", tags = ["authentication"])


@router.post(
    "/register",
    response_model = UserResponse,
    status_code = status.HTTP_201_CREATED,
)
@limiter.limit(settings.API_RATE_LIMIT_REGISTER)
def register(
    request: Request,
    user_data: UserCreate,
    db: Session = Depends(get_db),
) -> UserResponse:
    """
    Register a new user account
    """
    return AuthService.register_user(db, user_data)


@router.post(
    "/login",
    response_model = TokenResponse,
    status_code = status.HTTP_200_OK,
)
@limiter.limit(settings.API_RATE_LIMIT_LOGIN)
def login(
    request: Request,
    login_data: UserLogin,
    db: Session = Depends(get_db),
) -> TokenResponse:
    """
    Authenticate user and receive JWT token
    """
    return AuthService.login_user(db, login_data)
