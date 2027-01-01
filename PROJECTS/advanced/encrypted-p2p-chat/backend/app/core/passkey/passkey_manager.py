"""
©AngelaMos | 2026
passkey_manager.py

Creates WebAuthn options and checks the answers, using py_webauthn

Registering and signing in both begin with options that hold a random challenge
and end with a check of what the browser sent back. The authenticator has to
confirm that it asked for a PIN or biometric, and the answer has to come from
the origin of the site. A signature counter that did not go up is refused,
unless it stays at zero.

Connects to:
  auth_service.py - calls it, and stores the challenges and results
  auth.py (schemas) - models of the options and results
  config.py - id, name and origin of the site
  test_passkeys.py - tests it with a passkey in software
"""

import logging
import secrets
from typing import Any

from webauthn.helpers import (
    bytes_to_base64url,
    options_to_json_dict,
    parse_registration_credential_json,
)
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers.structs import (
    AttestationConveyancePreference,
    AuthenticatorSelectionCriteria,
    CredentialDeviceType,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from app.config import (
    settings,
    WEBAUTHN_CHALLENGE_BYTES,
)
from app.schemas.auth import (
    AuthenticationOptionsResponse,
    RegistrationOptionsResponse,
    VerifiedAuthentication,
    VerifiedRegistration,
)


logger = logging.getLogger(__name__)


class PasskeyManager:
    """
    WebAuthn passkey manager for registration and authentication

    A passkey is the only factor here, so both ceremonies demand proof
    that the authenticator verified its user with a PIN or biometric.
    Asking for it in the options is a request. Checking the signed flag
    is what enforces it
    """
    def __init__(self) -> None:
        """
        Initialize passkey manager with RP configuration
        """
        self.rp_id = settings.RP_ID
        self.rp_name = settings.RP_NAME
        self.rp_origin = settings.RP_ORIGIN

    def generate_registration_options(
        self,
        user_id: bytes,
        username: str,
        display_name: str,
    ) -> RegistrationOptionsResponse:
        """
        Generate WebAuthn registration options for passkey creation
        """
        challenge = secrets.token_bytes(WEBAUTHN_CHALLENGE_BYTES)

        options = generate_registration_options(
            rp_id = self.rp_id,
            rp_name = self.rp_name,
            user_id = user_id,
            user_name = username,
            user_display_name = display_name,
            challenge = challenge,
            attestation = AttestationConveyancePreference.NONE,
            authenticator_selection = AuthenticatorSelectionCriteria(
                resident_key = ResidentKeyRequirement.REQUIRED,
                user_verification = UserVerificationRequirement.REQUIRED,
            ),
        )

        return RegistrationOptionsResponse(
            options = options_to_json_dict(options),
            challenge = challenge,
        )

    def verify_registration(
        self,
        credential: dict[str,
                         Any],
        expected_challenge: bytes,
    ) -> VerifiedRegistration:
        """
        Verify WebAuthn registration response
        """
        parsed = parse_registration_credential_json(credential)
        verified = verify_registration_response(
            credential = parsed,
            expected_challenge = expected_challenge,
            expected_rp_id = self.rp_id,
            expected_origin = self.rp_origin,
            require_user_verification = True,
        )

        logger.info(
            "Verified registration for credential %s...",
            bytes_to_base64url(verified.credential_id)[: 16]
        )

        return VerifiedRegistration(
            credential_id = verified.credential_id,
            credential_public_key = verified.credential_public_key,
            sign_count = verified.sign_count,
            aaguid = verified.aaguid,
            attestation_format = verified.fmt,
            backup_eligible = self._can_be_backed_up(verified.credential_device_type),
            backup_state = verified.credential_backed_up,
            transports = set(parsed.response.transports or []),
        )

    def generate_authentication_options(
        self,
        allow_credentials: list[PublicKeyCredentialDescriptor] | None = None,
    ) -> AuthenticationOptionsResponse:
        """
        Generate WebAuthn authentication options for passkey verification
        """
        challenge = secrets.token_bytes(WEBAUTHN_CHALLENGE_BYTES)

        options = generate_authentication_options(
            rp_id = self.rp_id,
            challenge = challenge,
            allow_credentials = allow_credentials,
            user_verification = UserVerificationRequirement.REQUIRED,
        )

        return AuthenticationOptionsResponse(
            options = options_to_json_dict(options),
            challenge = challenge,
        )

    def verify_authentication(
        self,
        credential: dict[str,
                         Any],
        expected_challenge: bytes,
        credential_public_key: bytes,
        credential_current_sign_count: int,
    ) -> VerifiedAuthentication:
        """
        Verify WebAuthn authentication response

        The library also refuses a signature counter that did not move
        forward, which is the sign of a cloned authenticator. A counter
        that stays at zero is accepted, because it means that the
        authenticator does not count
        """
        verified = verify_authentication_response(
            credential = credential,
            expected_challenge = expected_challenge,
            expected_rp_id = self.rp_id,
            expected_origin = self.rp_origin,
            credential_public_key = credential_public_key,
            credential_current_sign_count = credential_current_sign_count,
            require_user_verification = True,
        )

        return VerifiedAuthentication(
            new_sign_count = verified.new_sign_count,
            backup_state = verified.credential_backed_up,
            backup_eligible = self._can_be_backed_up(verified.credential_device_type),
        )

    @staticmethod
    def _can_be_backed_up(device_type: CredentialDeviceType) -> bool:
        """
        Whether a passkey may be synced to other devices

        The library folds the backup-eligible flag into the device type
        and does not expose it separately
        """
        return device_type is CredentialDeviceType.MULTI_DEVICE


passkey_manager = PasskeyManager()
