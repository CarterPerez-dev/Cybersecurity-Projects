"""
ⒸAngelaMos | 2025
service.py

Business logic for programs, their scope and their rewards

Changes are for the owner alone, admins have a service of their own.
Readers pass require_visible, which answers the same for a hidden
program as for a missing one. get_program_by_id, which nothing calls
yet, has no such check.

Key exports:
  ProgramService - programs, assets and reward tiers
  require_visible - returns a program if the viewer may see it

Connects to:
  repository.py - queries for the three models
  Program.py - is_visible_to holds the rule
  dependencies.py - creates the service for a route
"""

from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession

from config import PROGRAM_ASSETS_MAX
from core.exceptions import (
    AssetNotFound,
    AuthenticationError,
    NotProgramOwner,
    ProgramNotFound,
    SlugAlreadyExists,
    TooManyAssets,
)
from user.User import User
from .Program import Program
from .schemas import (
    AssetCreate,
    AssetResponse,
    AssetUpdate,
    ProgramCreate,
    ProgramDetailResponse,
    ProgramListResponse,
    ProgramResponse,
    ProgramSummaryResponse,
    ProgramUpdate,
    RewardTierCreate,
    RewardTierResponse,
)
from .repository import (
    AssetRepository,
    ProgramRepository,
    RewardTierRepository,
)


def require_visible(
    program: Program | None,
    viewer: User | None,
    identifier: str,
) -> Program:
    """
    Return the program if the viewer may see it

    Hidden and missing programs look the same. Anonymous visitors get a 401 for both,
    because the frontend signs a returning owner in again on a 401 and not on a 404
    """
    if program is not None and program.is_visible_to(viewer):
        return program
    if viewer is None:
        raise AuthenticationError("Sign in to view this program")
    raise ProgramNotFound(identifier)


class ProgramService:
    """
    Business logic for program operations
    """
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def create_program(
        self,
        user: User,
        program_data: ProgramCreate,
    ) -> ProgramResponse:
        """
        Create a new bug bounty program
        """
        if await ProgramRepository.slug_exists(self.session, program_data.slug):
            raise SlugAlreadyExists(program_data.slug)

        program = await ProgramRepository.create(
            self.session,
            company_id = user.id,
            name = program_data.name,
            slug = program_data.slug,
            description = program_data.description,
            rules = program_data.rules,
            response_sla_hours = program_data.response_sla_hours,
            visibility = program_data.visibility,
        )
        return ProgramResponse.model_validate(program)

    async def get_program_by_slug(
        self,
        viewer: User | None,
        slug: str,
    ) -> ProgramDetailResponse:
        """
        Get program by slug with full details
        """
        program = require_visible(
            await ProgramRepository.get_by_slug_with_details(self.session,
                                                             slug),
            viewer,
            slug,
        )

        return ProgramDetailResponse(
            id = program.id,
            created_at = program.created_at,
            updated_at = program.updated_at,
            company_id = program.company_id,
            name = program.name,
            slug = program.slug,
            description = program.description,
            rules = program.rules,
            response_sla_hours = program.response_sla_hours,
            status = program.status,
            visibility = program.visibility,
            assets = [AssetResponse.model_validate(a) for a in program.assets],
            reward_tiers = [
                RewardTierResponse.model_validate(r) for r in program.reward_tiers
            ],
        )

    async def get_program_by_id(
        self,
        program_id: UUID,
    ) -> ProgramResponse:
        """
        Get program by ID
        """
        program = await ProgramRepository.get_by_id(self.session, program_id)
        if not program:
            raise ProgramNotFound(str(program_id))
        return ProgramResponse.model_validate(program)

    async def list_public_programs(
        self,
        page: int,
        size: int,
    ) -> ProgramListResponse:
        """
        List active public programs
        """
        skip = (page - 1) * size
        programs = await ProgramRepository.get_public_programs(
            self.session,
            skip = skip,
            limit = size,
        )
        total = await ProgramRepository.count_public_programs(self.session)
        return ProgramListResponse(
            items = [ProgramSummaryResponse.model_validate(p) for p in programs],
            total = total,
            page = page,
            size = size,
        )

    async def list_my_programs(
        self,
        user: User,
        page: int,
        size: int,
    ) -> ProgramListResponse:
        """
        List programs owned by user
        """
        skip = (page - 1) * size
        programs = await ProgramRepository.get_by_company(
            self.session,
            company_id = user.id,
            skip = skip,
            limit = size,
        )
        total = await ProgramRepository.count_by_company(self.session, user.id)
        return ProgramListResponse(
            items = [ProgramSummaryResponse.model_validate(p) for p in programs],
            total = total,
            page = page,
            size = size,
        )

    async def update_program(
        self,
        user: User,
        program_id: UUID,
        program_data: ProgramUpdate,
    ) -> ProgramResponse:
        """
        Update program details
        """
        program = await ProgramRepository.get_by_id(self.session, program_id)
        if not program:
            raise ProgramNotFound(str(program_id))

        if program.company_id != user.id:
            raise NotProgramOwner()

        update_dict = program_data.model_dump(exclude_unset = True)
        updated = await ProgramRepository.update(
            self.session,
            program,
            **update_dict,
        )
        return ProgramResponse.model_validate(updated)

    async def delete_program(
        self,
        user: User,
        program_id: UUID,
    ) -> None:
        """
        Delete a program
        """
        program = await ProgramRepository.get_by_id(self.session, program_id)
        if not program:
            raise ProgramNotFound(str(program_id))

        if program.company_id != user.id:
            raise NotProgramOwner()

        await ProgramRepository.delete(self.session, program)

    async def add_asset(
        self,
        user: User,
        program_id: UUID,
        asset_data: AssetCreate,
    ) -> AssetResponse:
        """
        Add asset to program scope
        """
        program = await ProgramRepository.get_by_id(self.session, program_id)
        if not program:
            raise ProgramNotFound(str(program_id))

        if program.company_id != user.id:
            raise NotProgramOwner()

        count = await AssetRepository.count_by_program(self.session, program_id)
        if count >= PROGRAM_ASSETS_MAX:
            raise TooManyAssets(PROGRAM_ASSETS_MAX)

        asset = await AssetRepository.create(
            self.session,
            program_id = program_id,
            asset_type = asset_data.asset_type,
            identifier = asset_data.identifier,
            in_scope = asset_data.in_scope,
            description = asset_data.description,
        )
        return AssetResponse.model_validate(asset)

    async def update_asset(
        self,
        user: User,
        program_id: UUID,
        asset_id: UUID,
        asset_data: AssetUpdate,
    ) -> AssetResponse:
        """
        Update an asset
        """
        program = await ProgramRepository.get_by_id(self.session, program_id)
        if not program:
            raise ProgramNotFound(str(program_id))

        if program.company_id != user.id:
            raise NotProgramOwner()

        asset = await AssetRepository.get_by_id(self.session, asset_id)
        if not asset or asset.program_id != program_id:
            raise AssetNotFound(str(asset_id))

        update_dict = asset_data.model_dump(exclude_unset = True)
        updated = await AssetRepository.update(
            self.session,
            asset,
            **update_dict,
        )
        return AssetResponse.model_validate(updated)

    async def delete_asset(
        self,
        user: User,
        program_id: UUID,
        asset_id: UUID,
    ) -> None:
        """
        Delete an asset
        """
        program = await ProgramRepository.get_by_id(self.session, program_id)
        if not program:
            raise ProgramNotFound(str(program_id))

        if program.company_id != user.id:
            raise NotProgramOwner()

        asset = await AssetRepository.get_by_id(self.session, asset_id)
        if not asset or asset.program_id != program_id:
            raise AssetNotFound(str(asset_id))

        await AssetRepository.delete(self.session, asset)

    async def list_assets(
        self,
        viewer: User | None,
        program_id: UUID,
    ) -> list[AssetResponse]:
        """
        List all assets for a program
        """
        require_visible(
            await ProgramRepository.get_by_id(self.session,
                                              program_id),
            viewer,
            str(program_id),
        )

        assets = await AssetRepository.get_by_program(self.session, program_id)
        return [AssetResponse.model_validate(a) for a in assets]

    async def set_reward_tiers(
        self,
        user: User,
        program_id: UUID,
        tiers: list[RewardTierCreate],
    ) -> list[RewardTierResponse]:
        """
        Set reward tiers for a program (replaces existing)

        The program is locked, so that of two simultaneous saves one replaces the other
        """
        program = await ProgramRepository.lock(self.session, program_id)
        if not program:
            raise ProgramNotFound(str(program_id))

        if program.company_id != user.id:
            raise NotProgramOwner()

        await RewardTierRepository.delete_by_program(self.session, program_id)

        created_tiers = []
        for tier_data in tiers:
            tier = await RewardTierRepository.create(
                self.session,
                program_id = program_id,
                severity = tier_data.severity,
                min_bounty = tier_data.min_bounty,
                max_bounty = tier_data.max_bounty,
                currency = tier_data.currency,
            )
            created_tiers.append(RewardTierResponse.model_validate(tier))

        return created_tiers

    async def list_reward_tiers(
        self,
        viewer: User | None,
        program_id: UUID,
    ) -> list[RewardTierResponse]:
        """
        List reward tiers for a program
        """
        require_visible(
            await ProgramRepository.get_by_id(self.session,
                                              program_id),
            viewer,
            str(program_id),
        )

        tiers = await RewardTierRepository.get_by_program(self.session, program_id)
        return [RewardTierResponse.model_validate(t) for t in tiers]
