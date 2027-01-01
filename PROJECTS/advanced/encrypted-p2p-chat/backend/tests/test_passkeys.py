"""
©AngelaMos | 2026
test_passkeys.py

Tests for PasskeyManager with a passkey in software

Nothing is mocked. The answers go through the same WebAuthn library as those of
a browser, and most tests send one that has to be refused.

Tests:
  The backup flags are taken from the data of the authenticator
  Neither registering nor signing in works without a PIN or biometric
  A signature counter that did not go up is refused
  A passkey that was used on another site is refused

Connects to:
  passkey_manager.py - the class under test
  authenticator.py - the software passkey and its flags
"""

import pytest
from webauthn.helpers.exceptions import (
    InvalidAuthenticationResponse,
    InvalidRegistrationResponse,
)

from app.config import settings
from app.core.passkey.passkey_manager import passkey_manager
from app.schemas.auth import VerifiedRegistration
from tests.authenticator import (
    BACKED_UP,
    BACKUP_ELIGIBLE,
    USER_PRESENT,
    USER_VERIFIED,
    SoftAuthenticator,
)


VERIFIED = USER_PRESENT | USER_VERIFIED


def _register(passkey: SoftAuthenticator) -> VerifiedRegistration:
    """
    Register a passkey and verify its answer
    """
    issued = passkey_manager.generate_registration_options(b"handle", "alice", "Alice")
    return passkey_manager.verify_registration(
        passkey.register(issued.options),
        issued.challenge,
    )


def _sign_in(
    passkey: SoftAuthenticator,
    registered: VerifiedRegistration,
    sign_count: int,
):
    """
    Sign in with a passkey whose last known counter is sign_count
    """
    issued = passkey_manager.generate_authentication_options()
    return passkey_manager.verify_authentication(
        passkey.authenticate(issued.options),
        issued.challenge,
        registered.credential_public_key,
        sign_count,
    )


@pytest.mark.parametrize(
    ("flags",
     "eligible",
     "backed_up"),
    [
        (VERIFIED,
         False,
         False),
        (VERIFIED | BACKUP_ELIGIBLE,
         True,
         False),
        (VERIFIED | BACKUP_ELIGIBLE | BACKED_UP,
         True,
         True),
    ],
    ids = ["device-bound",
           "syncable",
           "synced"],
)
def test_backup_flags_come_from_what_the_authenticator_signed(
    flags: int,
    eligible: bool,
    backed_up: bool,
) -> None:
    passkey = SoftAuthenticator(settings.RP_ORIGIN, flags = flags)

    registered = _register(passkey)
    signed_in = _sign_in(passkey, registered, registered.sign_count)

    assert (registered.backup_eligible,
            registered.backup_state) == (eligible,
                                         backed_up)
    assert (signed_in.backup_eligible, signed_in.backup_state) == (eligible, backed_up)
    assert signed_in.new_sign_count == 1


def test_registering_without_a_pin_or_biometric_is_refused() -> None:
    passkey = SoftAuthenticator(settings.RP_ORIGIN, flags = USER_PRESENT)

    with pytest.raises(InvalidRegistrationResponse, match = "verification"):
        _register(passkey)


def test_signing_in_without_a_pin_or_biometric_is_refused() -> None:
    passkey = SoftAuthenticator(settings.RP_ORIGIN)
    registered = _register(passkey)
    passkey.flags = USER_PRESENT

    with pytest.raises(InvalidAuthenticationResponse, match = "verification"):
        _sign_in(passkey, registered, 0)


def test_a_counter_that_does_not_move_forward_is_refused() -> None:
    passkey = SoftAuthenticator(settings.RP_ORIGIN)
    registered = _register(passkey)

    with pytest.raises(InvalidAuthenticationResponse, match = "sign count"):
        _sign_in(passkey, registered, sign_count = 5)


def test_a_passkey_used_on_another_site_is_refused() -> None:
    passkey = SoftAuthenticator("https://evil.example")

    with pytest.raises(InvalidRegistrationResponse, match = "origin"):
        _register(passkey)
