"""
ⒸAngelaMos | 2025
schemas.py

Requests and responses for programs, assets and reward tiers

An update keeps every field that is left out. null clears a field, and
is refused where the column needs a value. Lists have an excerpt instead
of the long texts. A bounty that is left out counts as 0, so a tier with
a minimum needs a maximum as well.

Key exports:
  ProgramCreate, ProgramUpdate, AssetCreate, AssetUpdate - requests
  RewardTiers - list of ranges, at most one for each severity
  ProgramDetailResponse, ProgramListResponse - one program, a page of them

Connects to:
  base_schema.py, field_types.py - shared rules and types
  routes.py, service.py - take and return them
"""

from typing import Annotated
from uuid import UUID

from pydantic import (
    AfterValidator,
    Field,
    ValidationInfo,
    field_validator,
)

from config import (
    ASSET_DESCRIPTION_MAX_LENGTH,
    ASSET_IDENTIFIER_MAX_LENGTH,
    AssetType,
    Currency,
    PROGRAM_DESCRIPTION_MAX_LENGTH,
    PROGRAM_NAME_MAX_LENGTH,
    PROGRAM_RULES_MAX_LENGTH,
    PROGRAM_SLUGS_RESERVED,
    ProgramStatus,
    ProgramVisibility,
    RESPONSE_SLA_HOURS_DEFAULT,
    RESPONSE_SLA_HOURS_MAX,
    RESPONSE_SLA_HOURS_MIN,
    Severity,
)
from core.base_schema import (
    BaseSchema,
    BaseResponseSchema,
)
from core.field_types import (
    Cents,
    ProgramSlug,
    require_value,
)


class RewardTierCreate(BaseSchema):
    """
    Schema for creating a reward tier
    """
    severity: Severity
    min_bounty: Cents = 0
    max_bounty: Cents = Field(default = 0, validate_default = True)
    currency: Currency = Currency.USD

    @field_validator("max_bounty")
    @classmethod
    def max_gte_min(cls, v: int, info: ValidationInfo) -> int:
        """
        Refuse a max bounty below the min bounty, also if it is 0 because it was left out
        """
        if "min_bounty" in info.data and v < info.data["min_bounty"]:
            raise ValueError("max_bounty must be >= min_bounty")
        return v


def require_one_tier_per_severity(
    tiers: list[RewardTierCreate],
) -> list[RewardTierCreate]:
    """
    Ensure no severity has two bounty ranges
    """
    if len({tier.severity for tier in tiers}) < len(tiers):
        raise ValueError("Each severity can have only one reward tier")
    return tiers


RewardTiers = Annotated[list[RewardTierCreate],
                        AfterValidator(require_one_tier_per_severity)]


class RewardTierResponse(BaseResponseSchema):
    """
    Schema for reward tier API responses
    """
    program_id: UUID
    severity: Severity
    min_bounty: int
    max_bounty: int
    currency: str


class AssetCreate(BaseSchema):
    """
    Schema for creating an asset
    """
    asset_type: AssetType = AssetType.DOMAIN
    identifier: str = Field(min_length = 1, max_length = ASSET_IDENTIFIER_MAX_LENGTH)
    in_scope: bool = True
    description: str | None = Field(
        default = None,
        max_length = ASSET_DESCRIPTION_MAX_LENGTH
    )


class AssetUpdate(BaseSchema):
    """
    Schema for updating an asset
    """
    asset_type: AssetType | None = None
    identifier: str | None = Field(
        default = None,
        min_length = 1,
        max_length = ASSET_IDENTIFIER_MAX_LENGTH
    )
    in_scope: bool | None = None
    description: str | None = Field(
        default = None,
        max_length = ASSET_DESCRIPTION_MAX_LENGTH
    )

    refuse_null = field_validator("asset_type", "identifier", "in_scope")(require_value)


class AssetResponse(BaseResponseSchema):
    """
    Schema for asset API responses
    """
    program_id: UUID
    asset_type: AssetType
    identifier: str
    in_scope: bool
    description: str | None


class ProgramCreate(BaseSchema):
    """
    Schema for creating a program
    """
    name: str = Field(min_length = 1, max_length = PROGRAM_NAME_MAX_LENGTH)
    slug: ProgramSlug
    description: str | None = Field(
        default = None,
        max_length = PROGRAM_DESCRIPTION_MAX_LENGTH
    )
    rules: str | None = Field(default = None, max_length = PROGRAM_RULES_MAX_LENGTH)
    response_sla_hours: int = Field(
        default = RESPONSE_SLA_HOURS_DEFAULT,
        ge = RESPONSE_SLA_HOURS_MIN,
        le = RESPONSE_SLA_HOURS_MAX
    )
    visibility: ProgramVisibility = ProgramVisibility.PUBLIC

    @field_validator("slug")
    @classmethod
    def refuse_reserved(cls, v: str) -> str:
        """
        Refuse slugs that would hide the program behind another route
        """
        if v in PROGRAM_SLUGS_RESERVED:
            raise ValueError(f"'{v}' is reserved, choose another slug")
        return v


class ProgramUpdate(BaseSchema):
    """
    Schema for updating a program
    """
    name: str | None = Field(
        default = None,
        min_length = 1,
        max_length = PROGRAM_NAME_MAX_LENGTH
    )
    description: str | None = Field(
        default = None,
        max_length = PROGRAM_DESCRIPTION_MAX_LENGTH
    )
    rules: str | None = Field(default = None, max_length = PROGRAM_RULES_MAX_LENGTH)
    response_sla_hours: int | None = Field(
        default = None,
        ge = RESPONSE_SLA_HOURS_MIN,
        le = RESPONSE_SLA_HOURS_MAX
    )
    status: ProgramStatus | None = None
    visibility: ProgramVisibility | None = None

    refuse_null = field_validator(
        "name",
        "response_sla_hours",
        "status",
        "visibility",
    )(require_value)


class ProgramResponse(BaseResponseSchema):
    """
    Schema for program API responses
    """
    company_id: UUID
    name: str
    slug: str
    description: str | None
    rules: str | None
    response_sla_hours: int
    status: ProgramStatus
    visibility: ProgramVisibility


class ProgramDetailResponse(ProgramResponse):
    """
    Schema for program detail with assets and rewards
    """
    assets: list[AssetResponse]
    reward_tiers: list[RewardTierResponse]


class ProgramSummaryResponse(BaseResponseSchema):
    """
    Schema for a program in a list, with the start of its description
    """
    company_id: UUID
    name: str
    slug: str
    excerpt: str | None
    response_sla_hours: int
    status: ProgramStatus
    visibility: ProgramVisibility


class ProgramListResponse(BaseSchema):
    """
    Schema for paginated program list
    """
    items: list[ProgramSummaryResponse]
    total: int
    page: int
    size: int
