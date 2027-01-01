"""
©AngelaMos | 2026
client_keys.py

An Ed25519 key in software, so tests can publish prekeys with a real signature

The server checks the signature of every upload, so a made-up one is refused.
The X25519 keys next to it need not be real, because the server only passes them
on. A signed prekey still has to be base64url text, since its bytes are signed.

Key exports:
  Signer - Has a public key and signs prekeys with the private half

Connects to:
  conftest.py - signs the prekey in KEYS with it
  test_prekey_service.py, test_prekey_locking.py - use it directly
"""

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url


class Signer:
    """
    The signing key of one identity, as a browser would hold it
    """
    def __init__(self) -> None:
        self._key = Ed25519PrivateKey.generate()
        self.public_key = bytes_to_base64url(
            self._key.public_key().public_bytes(
                Encoding.DER,
                PublicFormat.SubjectPublicKeyInfo,
            )
        )

    def sign(self, prekey: str) -> str:
        """
        Sign the bytes that a prekey stands for
        """
        return bytes_to_base64url(self._key.sign(base64url_to_bytes(prekey)))
