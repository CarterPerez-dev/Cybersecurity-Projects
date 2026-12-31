"""
©AngelaMos | 2026
authenticator.py

A passkey in software, so tests can register and sign in without a browser

SoftAuthenticator holds a real key pair and answers WebAuthn options the way a
browser with an authenticator does. A test picks the origin and the flags, so it
can also send what no browser would, such as an answer from another site.

Key exports:
  SoftAuthenticator - Answers options with register() and authenticate()
  USER_PRESENT, USER_VERIFIED, BACKUP_ELIGIBLE, BACKED_UP - Flags it can set

Connects to:
  conftest.py - registers users with it
  test_api.py, test_passkeys.py - use it directly
"""

import hashlib
import json
import secrets
import struct
from typing import Any

import cbor2
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.hashes import SHA256
from webauthn.helpers import bytes_to_base64url


USER_PRESENT = 0x01
USER_VERIFIED = 0x04
BACKUP_ELIGIBLE = 0x08
BACKED_UP = 0x10
HAS_CREDENTIAL = 0x40

COSE_ES256 = {1: 2, 3: -7, -1: 1}


class SoftAuthenticator:
    """
    A passkey in memory that signs exactly what a browser would send,
    so the real WebAuthn library verifies it and nothing is mocked
    """
    def __init__(
        self,
        origin: str,
        rp_id: str = "localhost",
        flags: int = USER_PRESENT | USER_VERIFIED,
        transports: tuple[str,
                          ...] = (),
    ) -> None:
        self.origin = origin
        self.transports = transports
        self.rp_id_hash = hashlib.sha256(rp_id.encode()).digest()
        self.flags = flags
        self.sign_count = 0
        self.credential_id = secrets.token_bytes(32)
        self._key = ec.generate_private_key(ec.SECP256R1())

    def register(self, options: dict[str, Any]) -> dict[str, Any]:
        """
        Answer navigator.credentials.create
        """
        point = self._key.public_key().public_numbers()
        public_key = cbor2.dumps(
            {
                **COSE_ES256,
                -2: point.x.to_bytes(32),
                -3: point.y.to_bytes(32),
            }
        )
        attested = (
            bytes(16) + struct.pack(">H",
                                    len(self.credential_id)) + self.credential_id +
            public_key
        )
        attestation = cbor2.dumps(
            {
                "fmt": "none",
                "attStmt": {},
                "authData": self._authenticator_data(HAS_CREDENTIAL) + attested,
            }
        )
        credential = self._credential(
            clientDataJSON = self._client_data("webauthn.create",
                                               options),
            attestationObject = attestation,
        )
        credential["response"]["transports"] = list(self.transports)
        return credential

    def authenticate(self, options: dict[str, Any]) -> dict[str, Any]:
        """
        Answer navigator.credentials.get
        """
        self.sign_count += 1
        client_data = self._client_data("webauthn.get", options)
        data = self._authenticator_data()
        signature = self._key.sign(
            data + hashlib.sha256(client_data).digest(),
            ec.ECDSA(SHA256()),
        )
        return self._credential(
            clientDataJSON = client_data,
            authenticatorData = data,
            signature = signature,
        )

    def _authenticator_data(self, extra_flags: int = 0) -> bytes:
        """
        Pack the site, the flags and the counter the way an authenticator does
        """
        return self.rp_id_hash + struct.pack(
            ">BI",
            self.flags | extra_flags,
            self.sign_count,
        )

    def _client_data(self, kind: str, options: dict[str, Any]) -> bytes:
        """
        Write the challenge and the origin down as JSON, as a browser does
        """
        return json.dumps(
            {
                "type": kind,
                "challenge": options["challenge"],
                "origin": self.origin,
                "crossOrigin": False,
            }
        ).encode()

    def _credential(self, **response: bytes) -> dict[str, Any]:
        """
        Wrap the parts of an answer into the JSON that the API expects
        """
        credential_id = bytes_to_base64url(self.credential_id)
        return {
            "id": credential_id,
            "rawId": credential_id,
            "type": "public-key",
            "response": {
                name: bytes_to_base64url(value)
                for name, value in response.items()
            },
        }
