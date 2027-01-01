"""
©AngelaMos | 2026
encryption.py

Routes for publishing public keys and fetching those of other users

A browser uploads the public halves of its keys and can ask which of them the
server holds. To start a chat, it fetches the prekey bundle of the other user,
which uses up one of that user's one-time prekeys. An upload has no field for
an owner. The keys are always stored for the user of the session.

Connects to:
  prekey_service.py - stores the keys and puts the bundles together
  dependencies.py - current_user() is the owner of an upload
  rate_limit.py - limits how often bundles can be fetched
  api-client.ts - calls the routes from the browser
"""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Request, status
from pydantic import BaseModel, Field
from sqlmodel.ext.asyncio.session import AsyncSession

from app.config import (
    IDENTITY_KEY_LENGTH,
    ONE_TIME_PREKEY_LENGTH,
    ONE_TIME_PREKEYS_PER_UPLOAD,
    RATE_LIMIT_PREKEY_BUNDLE,
    SIGNATURE_LENGTH,
    SIGNED_PREKEY_LENGTH,
)
from app.core.dependencies import current_user
from app.core.rate_limit import limiter
from app.models.Base import get_session
from app.models.User import User
from app.services.prekey_service import (
    PreKeyBundle,
    PublishedKeys,
    prekey_service,
)


router = APIRouter(prefix = "/encryption", tags = ["encryption"])

IdentityKeyText = Annotated[str,
                            Field(min_length = 1,
                                  max_length = IDENTITY_KEY_LENGTH)]
OneTimePrekeyText = Annotated[
    str,
    Field(min_length = 1,
          max_length = ONE_TIME_PREKEY_LENGTH)]


class ClientKeysUpload(BaseModel):
    """
    Request body for uploading client generated public keys
    """
    identity_key: IdentityKeyText
    identity_key_ed25519: IdentityKeyText
    signed_prekey: str = Field(min_length = 1, max_length = SIGNED_PREKEY_LENGTH)
    signed_prekey_signature: str = Field(min_length = 1, max_length = SIGNATURE_LENGTH)
    one_time_prekeys: list[OneTimePrekeyText] = Field(
        default = [],
        max_length = ONE_TIME_PREKEYS_PER_UPLOAD,
    )


@router.get(
    "/prekey-bundle/{user_id}",
    status_code = status.HTTP_200_OK,
    response_model = PreKeyBundle,
)
@limiter.limit(RATE_LIMIT_PREKEY_BUNDLE)
async def get_prekey_bundle(
    request: Request,
    user_id: UUID,
    user: User = Depends(current_user),
    session: AsyncSession = Depends(get_session),
) -> PreKeyBundle:
    """
    Returns a prekey bundle for initiating X3DH with the target user

    Each call spends one of the target's one-time prekeys, so it needs a
    session and a rate limit
    """
    return await prekey_service.get_prekey_bundle(session, user_id)


@router.get("/keys", status_code = status.HTTP_200_OK, response_model = PublishedKeys)
async def get_published_keys(
    user: User = Depends(current_user),
    session: AsyncSession = Depends(get_session),
) -> PublishedKeys:
    """
    Returns what the server holds for the caller, so a client can tell
    whether an upload was lost and when one-time prekeys run low
    """
    return await prekey_service.get_published_keys(session, user.id)


@router.post(
    "/keys",
    status_code = status.HTTP_201_CREATED,
    response_model = PublishedKeys,
)
async def upload_client_keys(
    keys: ClientKeysUpload,
    user: User = Depends(current_user),
    session: AsyncSession = Depends(get_session),
) -> PublishedKeys:
    """
    Stores the caller's own public keys

    The owner is the session's user and never a parameter. Whoever can
    publish keys for an account can read everything sent to it
    """
    return await prekey_service.store_client_keys(
        session,
        user.id,
        keys.identity_key,
        keys.identity_key_ed25519,
        keys.signed_prekey,
        keys.signed_prekey_signature,
        keys.one_time_prekeys,
    )
