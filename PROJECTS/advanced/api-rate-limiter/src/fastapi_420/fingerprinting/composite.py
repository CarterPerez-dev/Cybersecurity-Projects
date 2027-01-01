"""
ⒸAngelaMos | 2025
composite.py

Combines IP, header, and auth extractors into one fingerprint

The CompositeFingerprinter runs whichever extractors are enabled
for the configured fingerprint level (STRICT uses all three,
NORMAL adds only the User-Agent, RELAXED skips headers). A USE_*
setting changes one component of any level. STRICT also pulls TLS/JA3
fingerprint and geo ASN data from proxy headers when available. The
output FingerprintData tells the clients behind one address apart.
budgets.py decides whose budget the request is charged to.

Key exports:
  CompositeFingerprinter - orchestrates all extractors, built
    from settings via from_settings() classmethod

Connects to:
  ip.py - uses IPExtractor for IP extraction
  headers.py - uses HeadersExtractor for header fingerprinting
  auth.py - uses AuthExtractor for auth identity
  config.py - reads FingerprintSettings (TYPE_CHECKING)
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from fastapi_420.fingerprinting.auth import AuthExtractor
from fastapi_420.fingerprinting.headers import HeadersExtractor
from fastapi_420.fingerprinting.ip import IPExtractor
from fastapi_420.types import FingerprintData, FingerprintLevel

if TYPE_CHECKING:
    from starlette.requests import Request

    from fastapi_420.config import FingerprintSettings


logger = logging.getLogger("fastapi_420")


class CompositeFingerprinter:  # pylint: disable=too-many-instance-attributes
    """
    Combines multiple fingerprinting methods based on configuration

    Preset levels determine which extractors are used:
    - strict: All methods (IP, headers, auth, TLS, geo)
    - normal: IP + User-Agent + Auth (default)
    - relaxed: IP + Auth only
    - custom: The same as normal, to be changed with use_*

    A use_* argument switches one component on or off at any level
    """
    def __init__(
        self,
        level: FingerprintLevel = FingerprintLevel.NORMAL,
        ip_extractor: IPExtractor | None = None,
        headers_extractor: HeadersExtractor | None = None,
        auth_extractor: AuthExtractor | None = None,
        use_ip: bool | None = None,
        use_user_agent: bool | None = None,
        use_accept_headers: bool | None = None,
        use_header_order: bool | None = None,
        use_auth: bool | None = None,
        use_tls: bool | None = None,
        use_geo: bool | None = None,
    ) -> None:
        def choose(override: bool | None, preset: bool) -> bool:
            """
            Take the preset of the level, unless an argument overrides it
            """
            return preset if override is None else override

        is_strict = level == FingerprintLevel.STRICT
        is_relaxed = level == FingerprintLevel.RELAXED

        self.level = level
        self.use_ip = choose(use_ip, True)
        self.use_user_agent = choose(use_user_agent, not is_relaxed)
        self.use_accept_headers = choose(use_accept_headers, is_strict)
        self.use_header_order = choose(use_header_order, is_strict)
        self.use_auth = choose(use_auth, True)
        self.use_tls = choose(use_tls, is_strict)
        self.use_geo = choose(use_geo, is_strict)

        self._ip_extractor = ip_extractor or IPExtractor()
        self._headers_extractor = headers_extractor or HeadersExtractor(
            use_header_order = self.use_header_order,
        )
        self._auth_extractor = auth_extractor or AuthExtractor()

        if not self.use_ip:
            logger.warning(
                "USE_IP is off: a client that changes a header gets a new budget, "
                "unless its token was verified"
            )

    @classmethod
    def from_settings(cls, settings: FingerprintSettings) -> CompositeFingerprinter:
        """
        Create fingerprinter from settings
        """
        ip_extractor = IPExtractor(
            ipv6_prefix_length = settings.IPV6_PREFIX_LENGTH,
            trusted_proxies = settings.TRUSTED_PROXIES,
            trust_x_forwarded_for = settings.TRUST_X_FORWARDED_FOR,
        )

        secret = settings.JWT_SECRET
        auth_extractor = AuthExtractor(
            jwt_secret = secret.get_secret_value() if secret else None,
            jwt_algorithms = settings.JWT_ALGORITHMS,
        )

        overrides = settings.overrides
        return cls(
            level = settings.LEVEL,
            ip_extractor = ip_extractor,
            auth_extractor = auth_extractor,
            use_ip = overrides.get("USE_IP"),
            use_user_agent = overrides.get("USE_USER_AGENT"),
            use_accept_headers = overrides.get("USE_ACCEPT_HEADERS"),
            use_header_order = overrides.get("USE_HEADER_ORDER"),
            use_auth = overrides.get("USE_AUTH"),
            use_tls = overrides.get("USE_TLS"),
            use_geo = overrides.get("USE_GEO"),
        )

    async def extract(self, request: Request) -> FingerprintData:
        """
        Extract fingerprint data from request
        """
        raw_ip = ""
        normalized_ip = ""
        user_agent = None
        accept_language = None
        accept_encoding = None
        headers_hash = None
        auth_identifier = None
        auth_verified = False
        tls_fingerprint = None
        geo_asn = None

        if self.use_ip:
            raw_ip, normalized_ip = self._ip_extractor.extract(request)

        if self.use_user_agent:
            user_agent = self._headers_extractor.extract_user_agent(request)

        if self.use_accept_headers:
            accept_language = self._headers_extractor.extract_accept_language(request)
            accept_encoding = self._headers_extractor.extract_accept_encoding(request)

        if self.use_header_order:
            headers_hash = self._headers_extractor.compute_headers_hash(request)

        if self.use_auth:
            auth_identifier, auth_verified = self._auth_extractor.identify(request)

        if self.use_tls:
            tls_fingerprint = self._extract_tls_fingerprint(request)

        if self.use_geo:
            geo_asn = self._extract_geo_asn(request)

        return FingerprintData(
            ip = raw_ip,
            ip_normalized = normalized_ip,
            user_agent = user_agent,
            accept_language = accept_language,
            accept_encoding = accept_encoding,
            headers_hash = headers_hash,
            auth_identifier = auth_identifier,
            tls_fingerprint = tls_fingerprint,
            geo_asn = geo_asn,
            auth_verified = auth_verified,
        )

    def _extract_tls_fingerprint(self, request: Request) -> str | None:
        """
        Extract TLS/JA3 fingerprint if available

        Requires proxy to pass fingerprint in header
        """
        return (
            request.headers.get("X-JA3-Fingerprint")
            or request.headers.get("X-TLS-Fingerprint")
        )

    def _extract_geo_asn(self, request: Request) -> str | None:
        """
        Extract geographic ASN if available

        Requires geo lookup service to populate header
        """
        return (
            request.headers.get("X-Client-ASN") or request.headers.get("CF-IPCountry")
        )

    def is_authenticated(self, request: Request) -> bool:
        """
        Check if request has an identity that was verified
        """
        return self._auth_extractor.is_authenticated(request)
