"""
©AngelaMos | 2026
admin.py

Pydantic schemas for the admin user management endpoints

The role field in AdminUpdateRoleRequest uses a regex pattern built
from UserRole values to block invalid strings before they reach the
database layer.

Key exports:
  AdminUpdateRoleRequest - role change payload with pattern validation
  AdminUserListParams - pagination params for user listing

Connects to:
  models/User.py - imports UserRole for pattern generation
  schemas/common.py - extends Body and Page
  routes/admin.py - passed to S()
"""

from pydantic import Field

from app.models.User import UserRole
from app.schemas.common import Body, Page


VALID_ROLES = [r.value for r in UserRole]


class AdminUpdateRoleRequest(Body):
    """
    Payload for changing a user role
    """
    role: str = Field(pattern = f"^({'|'.join(VALID_ROLES)})$")


class AdminUserListParams(Page):
    """
    Query parameters for paginated user listing
    """
