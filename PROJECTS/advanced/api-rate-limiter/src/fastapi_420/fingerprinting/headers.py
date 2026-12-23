"""
ⒸAngelaMos | 2025
headers.py

HTTP header fingerprinting for client identification

Extracts browser-identifying headers (user-agent, accept-language,
accept-encoding) and computes a SHA256 hash across a set of
fingerprint-relevant headers. Optionally includes header ordering
in the hash. HTTP implementations send headers in different orders,
and nobody can change that in a browser. A script chooses the order as
freely as the values, so the hash tells honest clients apart and
proves nothing. A client that keeps changing it still ends at the
ceiling of its address.

Key exports:
  HeadersExtractor - extracts individual headers and computes
    a composite fingerprint hash via extract_all()
"""
from __future__ import annotations

import hashlib
from typing import TYPE_CHECKING, ClassVar

if TYPE_CHECKING:
    from starlette.requests import Request


class HeadersExtractor:
    """
    Extract fingerprint data from HTTP headers

    The order of the headers tells browsers apart whose other headers are
    the same. Only a script can change it, and then it means nothing
    """
    FINGERPRINT_HEADERS: ClassVar[list[str]] = [
        "user-agent",
        "accept",
        "accept-language",
        "accept-encoding",
        "connection",
        "upgrade-insecure-requests",
        "sec-fetch-site",
        "sec-fetch-mode",
        "sec-fetch-user",
        "sec-fetch-dest",
        "sec-ch-ua",
        "sec-ch-ua-mobile",
        "sec-ch-ua-platform",
    ]

    def __init__(
        self,
        use_header_order: bool = False,
        hash_length: int = 16,
    ) -> None:
        self.use_header_order = use_header_order
        self.hash_length = hash_length

    def extract_user_agent(self, request: Request) -> str | None:
        """
        Extract User-Agent header
        """
        return request.headers.get("user-agent")

    def extract_accept_language(self, request: Request) -> str | None:
        """
        Extract Accept-Language header
        """
        return request.headers.get("accept-language")

    def extract_accept_encoding(self, request: Request) -> str | None:
        """
        Extract Accept-Encoding header
        """
        return request.headers.get("accept-encoding")

    def compute_headers_hash(self, request: Request) -> str:
        """
        Compute hash of fingerprint-relevant headers

        Includes header ordering if configured. Headers that are not in
        FINGERPRINT_HEADERS do not count there either. Cookie, for
        example, comes and goes between two requests of one browser
        """
        components: list[str] = []

        if self.use_header_order:
            header_keys = [k.lower() for k in request.headers]
            components.append(
                "|".join(key for key in header_keys if key in self.FINGERPRINT_HEADERS)
            )

        for header_name in self.FINGERPRINT_HEADERS:
            value = request.headers.get(header_name, "")
            components.append(f"{header_name}={value}")

        fingerprint_string = "\n".join(components)
        hash_bytes = hashlib.sha256(fingerprint_string.encode()).hexdigest()

        return hash_bytes[: self.hash_length]

    def extract_all(self, request: Request) -> dict[str, str | None]:
        """
        Extract all header-based fingerprint data
        """
        return {
            "user_agent": self.extract_user_agent(request),
            "accept_language": self.extract_accept_language(request),
            "accept_encoding": self.extract_accept_encoding(request),
            "headers_hash": self.compute_headers_hash(request),
        }
