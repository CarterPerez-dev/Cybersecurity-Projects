"""
ⒸAngelaMos | 2025
service.py

Business logic for accounts

Whoever signs up with ADMIN_EMAIL becomes an admin as long as there is
none. A password change ends every session of the user. Admins cannot
delete, suspend or demote the last active admin. deactivate_user, which
nothing calls yet, does not check that.

Key exports:
  UserService - accounts, for users and for admins

Connects to:
  repository.py - queries for accounts
  auth/repository.py - revokes refresh tokens at a password change
  security.py - hashes and checks passwords
  dependencies.py - creates the service for a route
"""

from uuid import UUID
from sqlalchemy.ext.asyncio import (
    AsyncSession,
)

from auth.repository import RefreshTokenRepository
from config import settings, UserRole
from core.exceptions import (
    EmailAlreadyExists,
    LastAdmin,
    TokenRevokedError,
    UserNotFound,
    ValidationError,
)
from core.security import (
    hash_password,
    verify_password,
)
from .schemas import (
    AdminUserCreate,
    UserCreate,
    UserListResponse,
    UserResponse,
    UserUpdate,
    UserUpdateAdmin,
)
from .User import User
from .repository import UserRepository


class UserService:
    """
    Business logic for user operations
    """
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def create_user(
        self,
        user_data: UserCreate,
    ) -> UserResponse:
        """
        Register a new user

        The configured admin address gets the admin role while nobody else has it
        """
        if await UserRepository.email_exists(self.session, user_data.email):
            raise EmailAlreadyExists(user_data.email)

        role = UserRole.USER
        if (user_data.email == settings.ADMIN_EMAIL
                and not await UserRepository.admin_exists(self.session)):
            role = UserRole.ADMIN

        hashed = await hash_password(user_data.password)
        user = await UserRepository.create_user(
            self.session,
            email = user_data.email,
            hashed_password = hashed,
            full_name = user_data.full_name,
            role = role,
        )
        return UserResponse.model_validate(user)

    async def get_user_by_id(
        self,
        user_id: UUID,
    ) -> UserResponse:
        """
        Get user by ID
        """
        user = await UserRepository.get_by_id(self.session, user_id)
        if not user:
            raise UserNotFound(str(user_id))
        return UserResponse.model_validate(user)

    async def get_visible_user(
        self,
        viewer: User,
        user_id: UUID,
    ) -> UserResponse:
        """
        Get user by ID if it is the viewer or the viewer is an admin

        Anyone else gets the answer for an account that does not exist
        """
        if viewer.id != user_id and viewer.role != UserRole.ADMIN:
            raise UserNotFound(str(user_id))
        return await self.get_user_by_id(user_id)

    async def get_user_model_by_id(
        self,
        user_id: UUID,
    ) -> User:
        """
        Get user model by ID (for internal use)
        """
        user = await UserRepository.get_by_id(self.session, user_id)
        if not user:
            raise UserNotFound(str(user_id))
        return user

    async def update_user(
        self,
        user: User,
        user_data: UserUpdate,
    ) -> UserResponse:
        """
        Update user profile
        """
        update_dict = user_data.model_dump(exclude_unset = True)
        updated_user = await UserRepository.update(self.session, user, **update_dict)
        return UserResponse.model_validate(updated_user)

    async def change_password(
        self,
        user: User,
        current_password: str,
        new_password: str,
    ) -> None:
        """
        Change user password and end every session of the user

        The user is read again after the slow hashing. If the token version is another
        one by then, somebody was faster and has ended the session behind this request
        """
        token_version = user.token_version
        is_valid, _ = await verify_password(current_password, user.hashed_password)
        if not is_valid:
            raise ValidationError(
                "Current password is incorrect",
                field = "current_password",
            )

        hashed = await hash_password(new_password)

        current = await UserRepository.lock(self.session, user.id)
        if current is None or current.token_version != token_version:
            raise TokenRevokedError()

        await UserRepository.update_password(self.session, current, hashed)
        await RefreshTokenRepository.revoke_all_user_tokens(self.session, current.id)

    async def deactivate_user(
        self,
        user: User,
    ) -> UserResponse:
        """
        Deactivate user account
        """
        updated = await UserRepository.update(self.session, user, is_active = False)
        return UserResponse.model_validate(updated)

    async def list_users(
        self,
        page: int,
        size: int,
    ) -> UserListResponse:
        """
        List users with pagination
        """
        skip = (page - 1) * size
        users = await UserRepository.get_multi(self.session, skip = skip, limit = size)
        total = await UserRepository.count(self.session)
        return UserListResponse(
            items = [UserResponse.model_validate(u) for u in users],
            total = total,
            page = page,
            size = size,
        )

    async def admin_create_user(
        self,
        user_data: AdminUserCreate,
    ) -> UserResponse:
        """
        Admin creates a new user
        """
        if await UserRepository.email_exists(self.session, user_data.email):
            raise EmailAlreadyExists(user_data.email)

        hashed = await hash_password(user_data.password)
        user = await UserRepository.create(
            self.session,
            email = user_data.email,
            hashed_password = hashed,
            full_name = user_data.full_name,
            role = user_data.role,
            is_active = user_data.is_active,
            is_verified = user_data.is_verified,
        )
        return UserResponse.model_validate(user)

    async def require_another_admin(self, user: User) -> None:
        """
        Refuse to take away the last admin, because nobody could appoint a new one
        """
        if await UserRepository.lock_active_admins(self.session) == [user.id]:
            raise LastAdmin()

    async def admin_update_user(
        self,
        user_id: UUID,
        user_data: UserUpdateAdmin,
    ) -> UserResponse:
        """
        Admin updates a user
        """
        user = await UserRepository.get_by_id(self.session, user_id)
        if not user:
            raise UserNotFound(str(user_id))

        update_dict = user_data.model_dump(exclude_unset = True)

        if "email" in update_dict:
            existing = await UserRepository.get_by_email(
                self.session,
                update_dict["email"]
            )
            if existing and existing.id != user_id:
                raise EmailAlreadyExists(update_dict["email"])

        role = update_dict.get("role", user.role)
        if role != UserRole.ADMIN or not update_dict.get("is_active", user.is_active):
            await self.require_another_admin(user)

        updated_user = await UserRepository.update(self.session, user, **update_dict)
        return UserResponse.model_validate(updated_user)

    async def admin_delete_user(
        self,
        user_id: UUID,
    ) -> None:
        """
        Admin deletes a user (hard delete)
        """
        user = await UserRepository.get_by_id(self.session, user_id)
        if not user:
            raise UserNotFound(str(user_id))

        await self.require_another_admin(user)
        await UserRepository.delete(self.session, user)
