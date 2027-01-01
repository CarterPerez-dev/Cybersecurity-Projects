"""
ⒸAngelaMos | 2025
enums.py

Fixed sets of values, and the column type that stores them

SafeEnum stores the value of a member, where SQLAlchemy would store its
name, so a member can be renamed without touching the data. A column
with an unknown_value reads anything it does not know as that member, on
PostgreSQL as well, where a type of the driver takes the place of this
one. Without one, such a row cannot be loaded. The docstring of an enum
that a schema uses is shown in the API documentation.

Key exports:
  SafeEnum - column type for these enums
  UserRole, ReportStatus, Severity and the others - allowed values

Connects to:
  config.py - passes SafeEnum and all enums on to other modules
  env.py - writes SafeEnum into new migrations as a plain Enum
"""

from enum import Enum, StrEnum
from typing import Any

import sqlalchemy as sa


def enum_values_callable(enum_class: type[Enum]) -> list[str]:
    """
    Returns enum VALUES (not names) for SQLAlchemy storage

    Prevents the common trap where SQLAlchemy stores enum NAMES by default,
    causing database breakage if you rename an enum member
    """
    return [str(item.value) for item in enum_class]


class SafeEnum(sa.Enum):
    """
    SQLAlchemy Enum type that stores VALUES and handles unknown values gracefully

    https://blog.wrouesnel.com/posts/sqlalchemy-enums-careful-what-goes-into-the-database/
    """
    def __init__(self, *enums: type[Enum], **kw: Any) -> None:
        if "values_callable" not in kw:
            kw["values_callable"] = enum_values_callable
        super().__init__(*enums, **kw)
        self._unknown_value = (
            kw["_adapted_from"]._unknown_value
            if "_adapted_from" in kw else kw.get("unknown_value")
        )

    def _object_value_for_elem(self, elem: str) -> Enum:
        """
        Override to return unknown_value instead of raising LookupError
        """
        try:
            return self._object_lookup[elem]
        except LookupError:
            if self._unknown_value is not None:
                return self._unknown_value
            raise

    def adapt(self, cls: type[Any], **kw: Any) -> Any:
        """
        Hand the override on, because SQLAlchemy reads the column of a PostgreSQL enum
        with a type of the driver and not with this one
        """
        adapted = super().adapt(cls, **kw)
        vars(adapted)["_object_value_for_elem"] = self._object_value_for_elem
        return adapted


class Environment(StrEnum):
    """
    Application environment
    """
    DEVELOPMENT = "development"
    STAGING = "staging"
    PRODUCTION = "production"


class UserRole(StrEnum):
    """
    User roles for authorization
    """
    UNKNOWN = "unknown"
    USER = "user"
    COMPANY = "company"
    ADMIN = "admin"


class TokenType(StrEnum):
    """
    JWT token types
    """
    ACCESS = "access"
    REFRESH = "refresh"


class HealthStatus(StrEnum):
    """
    Health check status values
    """
    HEALTHY = "healthy"
    UNHEALTHY = "unhealthy"
    DEGRADED = "degraded"


class ProgramStatus(StrEnum):
    """
    Bug bounty program lifecycle status
    """
    DRAFT = "draft"
    ACTIVE = "active"
    PAUSED = "paused"
    CLOSED = "closed"


class ProgramVisibility(StrEnum):
    """
    Bug bounty program visibility level
    """
    PUBLIC = "public"
    PRIVATE = "private"
    INVITE_ONLY = "invite_only"


class AssetType(StrEnum):
    """
    Type of asset in a bug bounty program scope
    """
    DOMAIN = "domain"
    API = "api"
    MOBILE_APP = "mobile_app"
    SOURCE_CODE = "source_code"
    HARDWARE = "hardware"
    OTHER = "other"


class Currency(StrEnum):
    """
    The one currency of all amounts, because bounties and totals are stored without any
    """
    USD = "USD"


class Severity(StrEnum):
    """
    Vulnerability severity levels aligned with CVSS
    """
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class ReportStatus(StrEnum):
    """
    Vulnerability report lifecycle status
    """
    NEW = "new"
    TRIAGING = "triaging"
    NEEDS_MORE_INFO = "needs_more_info"
    ACCEPTED = "accepted"
    DUPLICATE = "duplicate"
    INFORMATIVE = "informative"
    NOT_APPLICABLE = "not_applicable"
    RESOLVED = "resolved"
    DISCLOSED = "disclosed"
