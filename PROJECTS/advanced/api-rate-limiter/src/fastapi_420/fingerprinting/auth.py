"""
ⒸAngelaMos | 2025
auth.py

Authentication identifier extraction from requests

Pulls client identity from auth mechanisms in priority order:
JWT Bearer tokens (with optional signature verification), API
keys (from header or query param), and session cookies. When a
token is found, it can be SHA256-hashed for privacy so the
rate limiter tracks identity without storing raw credentials.

Only a JWT whose signature was checked proves who sent it. The
other identifiers tell clients apart, but anyone can make one up.
That is why the JWT comes first. An API key in front of it would let
a signed-in user open a new budget with every made-up key.

The Authorization header is read with the function that HTTPBearer
of FastAPI uses, so both agree on who is signed in.

Key exports:
  AuthExtractor - extracts auth identifiers with extract() and
    identify(), which also tells whether the identity was verified,
    and checks authentication status via is_authenticated()
"""

from __future__ import annotations

import jwt
import json
import base64
import hashlib
from typing import TYPE_CHECKING

from fastapi.security.utils import get_authorization_scheme_param

if TYPE_CHECKING:
    from starlette.requests import Request


BEARER = "bearer"


class AuthExtractor:
    """
    Extract authentication identifiers from requests

    Supports JWT tokens, API keys in headers/query params,
    and session-based authentication
    """
    def __init__(
        self,
        jwt_secret: str | None = None,
        jwt_algorithms: list[str] | None = None,
        api_key_header: str = "X-API-Key",
        api_key_query_param: str = "api_key",
        session_cookie: str = "session_id",
        hash_identifiers: bool = True,
        hash_length: int = 16,
    ) -> None:
        self.jwt_secret = jwt_secret
        self.jwt_algorithms = jwt_algorithms or ["HS256"]
        self.api_key_header = api_key_header
        self.api_key_query_param = api_key_query_param
        self.session_cookie = session_cookie
        self.hash_identifiers = hash_identifiers
        self.hash_length = hash_length

    def identify(self, request: Request) -> tuple[str | None, bool]:
        """
        Extract authentication identifier using fallback chain

        Returns tuple of (identifier, verified)
        Order: JWT -> API Key (header) -> API Key (query) -> Session -> None
        """
        subject = self._extract_jwt_subject(request)
        identifier = (
            subject or self._extract_api_key_header(request)
            or self._extract_api_key_query(request) or self._extract_session(request)
        )

        if identifier and self.hash_identifiers:
            identifier = self._hash_identifier(identifier)

        return identifier, bool(subject and self.jwt_secret)

    def extract(self, request: Request) -> str | None:
        """
        Extract authentication identifier without its verification status
        """
        return self.identify(request)[0]

    def _extract_jwt_subject(self, request: Request) -> str | None:
        """
        Extract subject claim from JWT Bearer token

        Checks the signature and the validity period. Which audience
        a token is for is up to the app, and numeric subjects count
        """
        scheme, token = get_authorization_scheme_param(
            request.headers.get("Authorization")
        )
        if scheme.lower() != BEARER:
            return None

        if not self.jwt_secret:
            return self._extract_jwt_subject_unsafe(token)

        try:
            payload = jwt.decode(
                token,
                self.jwt_secret,
                algorithms = self.jwt_algorithms,
                options = {
                    "verify_aud": False,
                    "verify_sub": False
                },
            )
        except Exception:
            return None

        subject = payload.get("sub")
        return None if subject is None else str(subject)

    def _extract_jwt_subject_unsafe(self, token: str) -> str | None:
        """
        Extract subject from JWT without verification

        Used when jwt_secret is not configured - only extracts
        the claim for rate limiting purposes, does NOT validate
        """
        try:
            parts = token.split(".")
            if len(parts) != 3:
                return None

            payload_b64 = parts[1]
            padding = 4 - len(payload_b64) % 4
            if padding != 4:
                payload_b64 += "=" * padding

            payload_bytes = base64.urlsafe_b64decode(payload_b64)
            payload = json.loads(payload_bytes)

            return str(payload.get("sub", ""))
        except Exception:
            return None

    def _extract_api_key_header(self, request: Request) -> str | None:
        """
        Extract API key from header
        """
        return request.headers.get(self.api_key_header)

    def _extract_api_key_query(self, request: Request) -> str | None:
        """
        Extract API key from query parameter
        """
        return request.query_params.get(self.api_key_query_param)

    def _extract_session(self, request: Request) -> str | None:
        """
        Extract session ID from cookie
        """
        return request.cookies.get(self.session_cookie)

    def _hash_identifier(self, identifier: str) -> str:
        """
        Hash identifier for privacy

        A token can name anything as its subject, even half of a
        surrogate pair, which is not valid UTF-8
        """
        identifier_bytes = identifier.encode("utf-8", "surrogatepass")
        hash_bytes = hashlib.sha256(identifier_bytes).hexdigest()
        return hash_bytes[: self.hash_length]

    def is_authenticated(self, request: Request) -> bool:
        """
        Check if request has an identity that was verified
        """
        return self.identify(request)[1]
