"""
ⒸAngelaMos | 2025
routes.py
"""

from uuid import UUID

from fastapi import (
    APIRouter,
    Request,
    Response,
    status,
)
from slowapi.util import get_remote_address

from config import settings
from core.dependencies import CurrentUser
from core.rate_limit import limiter
from core.responses import (
    AUTH_401,
    CONFLICT_409,
    NOT_FOUND_404,
)
from .schemas import (
    UserCreate,
    UserResponse,
    UserUpdate,
)
from .dependencies import UserServiceDep


router = APIRouter(prefix = "/users", tags = ["users"])


@router.post(
    "",
    response_model = UserResponse,
    status_code = status.HTTP_201_CREATED,
    responses = {**CONFLICT_409},
)
@limiter.limit(settings.RATE_LIMIT_AUTH, key_func = get_remote_address)
async def create_user(
    request: Request,
    response: Response,
    user_service: UserServiceDep,
    user_data: UserCreate,
) -> UserResponse:
    """
    Register a new user
    """
    return await user_service.create_user(user_data)


@router.get(
    "/{user_id}",
    response_model = UserResponse,
    responses = {
        **AUTH_401,
        **NOT_FOUND_404
    },
)
async def get_user(
    user_service: UserServiceDep,
    user_id: UUID,
    current_user: CurrentUser,
) -> UserResponse:
    """
    Get your own account by ID, or any account as an admin
    """
    return await user_service.get_visible_user(current_user, user_id)


@router.patch(
    "/me",
    response_model = UserResponse,
    responses = {**AUTH_401},
)
async def update_current_user(
    user_service: UserServiceDep,
    current_user: CurrentUser,
    user_data: UserUpdate,
) -> UserResponse:
    """
    Update current user profile
    """
    return await user_service.update_user(current_user, user_data)
