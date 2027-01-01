"""
ⒸAngelaMos | 2025
test_fingerprinting.py

Tests for all fingerprinting components

Tests:
  IPExtractor - IPv4, IPv6 network prefixes, mapped addresses,
    X-Forwarded-For parsing, private detection
  Trusted proxies - networks, ports, spoofed and repeated headers,
    X-Real-IP, which never counts, and warnings about half a setup
  HeadersExtractor - individual headers, composite hash, ordering
  AuthExtractor - JWT, API key, session cookie, their order, how the
    scheme may be written, which credentials count as authenticated
  CompositeFingerprinter - all levels, settings that change one
    component of a level, composite key generation
"""
from __future__ import annotations

from typing import Any

import pytest

from fastapi_420.config import FingerprintSettings
from fastapi_420.fingerprinting.ip import IPExtractor
from fastapi_420.fingerprinting.headers import HeadersExtractor
from fastapi_420.fingerprinting.auth import AuthExtractor
from fastapi_420.fingerprinting.composite import CompositeFingerprinter
from fastapi_420.types import FingerprintLevel

from tests.conftest import (
    TEST_IP_V4,
    TEST_IP_V4_PRIVATE,
    TEST_IP_V6,
    TEST_IP_LOCALHOST,
    TEST_USER_AGENT,
    TEST_ACCEPT_LANGUAGE,
    TEST_ACCEPT_ENCODING,
    TEST_JWT_SECRET,
    TEST_JWT_TOKEN,
    TEST_API_KEY,
    TEST_SESSION_ID,
    RequestFactory,
    signed_token,
)


class TestIPExtractor:
    """
    Tests for IP address extraction and normalization
    """
    def test_extract_basic_ipv4(self) -> None:
        extractor = IPExtractor()
        request = RequestFactory.create(client_ip = TEST_IP_V4)
        raw_ip, normalized_ip = extractor.extract(request)

        assert raw_ip == TEST_IP_V4
        assert normalized_ip == TEST_IP_V4

    def test_extract_localhost(self) -> None:
        extractor = IPExtractor()
        request = RequestFactory.create(client_ip = TEST_IP_LOCALHOST)
        raw_ip, normalized_ip = extractor.extract(request)

        assert raw_ip == TEST_IP_LOCALHOST
        assert normalized_ip == TEST_IP_LOCALHOST

    def test_extract_private_ip(self) -> None:
        extractor = IPExtractor()
        request = RequestFactory.create(client_ip = TEST_IP_V4_PRIVATE)
        raw_ip, normalized_ip = extractor.extract(request)

        assert raw_ip == TEST_IP_V4_PRIVATE
        assert normalized_ip == TEST_IP_V4_PRIVATE

    def test_ipv6_normalization_to_64_prefix(self) -> None:
        extractor = IPExtractor()
        request = RequestFactory.create(client_ip = TEST_IP_V6)
        raw_ip, normalized_ip = extractor.extract(request)

        assert raw_ip == TEST_IP_V6
        assert normalized_ip == "2001:db8:85a3:8d3::"

    @pytest.mark.parametrize(
        ("prefix_length",
         "network"),
        [
            (48,
             "2001:db8:85a3::"),
            (56,
             "2001:db8:85a3:800::"),
            (64,
             "2001:db8:85a3:8d3::"),
            (128,
             "2001:db8:85a3:8d3:1319:8a2e:370:7334"),
        ],
    )
    def test_ipv6_custom_prefix_length(self, prefix_length: int, network: str) -> None:
        extractor = IPExtractor(ipv6_prefix_length = prefix_length)
        request = RequestFactory.create(client_ip = TEST_IP_V6)
        _, normalized_ip = extractor.extract(request)

        assert normalized_ip == network

    def test_ipv4_mapped_ipv6(self) -> None:
        extractor = IPExtractor()
        ipv4_mapped = "::ffff:192.168.1.100"
        request = RequestFactory.create(client_ip = ipv4_mapped)
        _, normalized_ip = extractor.extract(request)

        assert normalized_ip == "192.168.1.100"

    def test_invalid_ip_passthrough(self) -> None:
        extractor = IPExtractor()
        request = RequestFactory.create(client_ip = "invalid_ip")
        raw_ip, normalized_ip = extractor.extract(request)

        assert raw_ip == "invalid_ip"
        assert normalized_ip == "invalid_ip"

    def test_x_forwarded_for_disabled(self) -> None:
        extractor = IPExtractor(trust_x_forwarded_for = False)
        request = RequestFactory.with_forwarded_for(
            forwarded_ips = ["10.0.0.1",
                             "192.168.1.1"],
            client_ip = TEST_IP_V4,
        )
        raw_ip, _ = extractor.extract(request)

        assert raw_ip == TEST_IP_V4

    def test_x_forwarded_for_enabled(self) -> None:
        extractor = IPExtractor(trust_x_forwarded_for = True)
        request = RequestFactory.with_forwarded_for(
            forwarded_ips = ["10.0.0.1",
                             "192.168.1.1"],
            client_ip = TEST_IP_V4,
        )
        raw_ip, _ = extractor.extract(request)

        assert raw_ip == "192.168.1.1"

    def test_x_forwarded_for_with_trusted_proxies(self) -> None:
        extractor = IPExtractor(
            trust_x_forwarded_for = True,
            trusted_proxies = ["192.168.1.1"],
        )
        request = RequestFactory.with_forwarded_for(
            forwarded_ips = ["10.0.0.1",
                             "192.168.1.1"],
            client_ip = "192.168.1.1",
        )
        raw_ip, _ = extractor.extract(request)

        assert raw_ip == "10.0.0.1"

    def test_is_ipv6(self) -> None:
        extractor = IPExtractor()
        assert extractor.is_ipv6(TEST_IP_V6) is True
        assert extractor.is_ipv6(TEST_IP_V4) is False
        assert extractor.is_ipv6("invalid") is False

    def test_is_private(self) -> None:
        extractor = IPExtractor()
        assert extractor.is_private(TEST_IP_V4_PRIVATE) is True
        assert extractor.is_private(TEST_IP_LOCALHOST) is True
        assert extractor.is_private("8.8.8.8") is False
        assert extractor.is_private("invalid") is False


class TestTrustedProxies:
    """
    Tests for which address is believed behind one or more proxies
    """
    @staticmethod
    def resolve(
        forwarded: str | list[str],
        peer: str | None = "10.0.0.5",
        trusted: str = "10.0.0.0/8",
    ) -> str:
        """
        Resolve the client address with one trusted network
        """
        extractor = IPExtractor(
            trust_x_forwarded_for = True,
            trusted_proxies = [trusted],
        )
        lines = [forwarded] if isinstance(forwarded, str) else forwarded
        request = RequestFactory.create(
            client_ip = peer,
            repeated_headers = [("X-Forwarded-For",
                                 line) for line in lines],
        )
        return extractor.extract(request)[1]

    def test_network_covers_every_hop(self) -> None:
        for client in ("203.0.113.7", "198.51.100.9"):
            assert self.resolve(f"{client}, 10.0.3.7") == client

    def test_spoofed_entry_is_left_of_the_real_one(self) -> None:
        assert self.resolve("198.51.100.1, 203.0.113.7, 10.0.3.7") == "203.0.113.7"

    def test_header_from_an_unknown_peer_is_ignored(self) -> None:
        assert self.resolve("198.51.100.1", peer = "203.0.113.66") == "203.0.113.66"

    def test_line_added_by_the_proxy_wins_over_the_clients_line(self) -> None:
        assert self.resolve(["198.51.100.1", "203.0.113.7"]) == "203.0.113.7"

    def test_unix_socket_peer_is_the_local_proxy(self) -> None:
        assert self.resolve("203.0.113.7", peer = None) == "203.0.113.7"

    @pytest.mark.parametrize(
        "trusted",
        [
            "10.0.0.5",
            "10.0.0.0/8",
            "::ffff:10.0.0.5",
            "::ffff:10.0.0.0/104",
            "::ffff:0:0/96",
        ],
    )
    def test_peer_on_a_dual_stack_listener(self, trusted: str) -> None:
        address = self.resolve(
            "203.0.113.7",
            peer = "::ffff:10.0.0.5",
            trusted = trusted,
        )

        assert address == "203.0.113.7"

    def test_mapped_network_covers_no_address_outside_of_it(self) -> None:
        address = self.resolve(
            "203.0.113.7",
            peer = "::ffff:11.0.0.5",
            trusted = "::ffff:10.0.0.0/104",
        )

        assert address == "11.0.0.5"

    @pytest.mark.parametrize(
        ("entry",
         "address"),
        [
            ("203.0.113.7:50001",
             "203.0.113.7"),
            ("[2001:db8:1:2::9]:443",
             "2001:db8:1:2::"),
            ("[2001:db8:1:2::9]",
             "2001:db8:1:2::"),
            ("::ffff:203.0.113.7",
             "203.0.113.7"),
        ],
    )
    def test_port_is_not_part_of_the_address(self, entry: str, address: str) -> None:
        assert self.resolve(entry) == address

    @pytest.mark.parametrize("entry", ["unknown", "", "203.0.113.7:port:9"])
    def test_unreadable_entry_does_not_expose_the_one_before_it(
        self,
        entry: str,
    ) -> None:
        assert self.resolve(f"198.51.100.1, {entry}") == "10.0.0.5"

    def test_request_that_starts_at_a_trusted_hop(self) -> None:
        assert self.resolve("10.0.9.9, 10.0.3.7") == "10.0.9.9"

    @pytest.mark.parametrize("trusted_proxies", [[], ["10.0.0.0/8"]])
    @pytest.mark.parametrize("trust_x_forwarded_for", [True, False])
    def test_real_ip_header_is_never_read(
        self,
        trust_x_forwarded_for: bool,
        trusted_proxies: list[str],
    ) -> None:
        extractor = IPExtractor(
            trust_x_forwarded_for = trust_x_forwarded_for,
            trusted_proxies = trusted_proxies,
        )
        request = RequestFactory.create(
            client_ip = "10.0.0.5",
            headers = {"X-Real-IP": "203.0.113.7"},
        )

        assert extractor.extract(request)[0] == "10.0.0.5"

    @pytest.mark.parametrize(
        ("options",
         "warnings"),
        [
            ({},
             []),
            (
                {
                    "trust_x_forwarded_for": True,
                    "trusted_proxies": ["10.0.0.5"]
                },
                [],
            ),
            ({
                "trust_x_forwarded_for": True
            },
             ["TRUST_X_FORWARDED_FOR is on"]),
            ({
                "trusted_proxies": ["10.0.0.5"]
            },
             ["TRUSTED_PROXIES has no effect"]),
        ],
        ids = ["neither",
               "both",
               "only the header",
               "only the proxies"],
    )
    def test_warns_about_half_a_proxy_setup(
        self,
        options: dict[str,
                      Any],
        warnings: list[str],
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        IPExtractor(**options)

        assert len(caplog.messages) == len(warnings)
        assert all(text in caplog.text for text in warnings)


class TestHeadersExtractor:
    """
    Tests for HTTP header extraction and fingerprinting
    """
    def test_extract_user_agent(self) -> None:
        extractor = HeadersExtractor()
        request = RequestFactory.create()
        user_agent = extractor.extract_user_agent(request)

        assert user_agent == TEST_USER_AGENT

    @pytest.mark.parametrize("sent", [None, ""], ids = ["missing", "empty"])
    def test_extract_user_agent_missing(self, sent: str | None) -> None:
        extractor = HeadersExtractor()
        request = RequestFactory.create(headers = {"user-agent": sent})
        user_agent = extractor.extract_user_agent(request)

        assert user_agent == sent

    def test_extract_accept_language(self) -> None:
        extractor = HeadersExtractor()
        request = RequestFactory.create()
        accept_lang = extractor.extract_accept_language(request)

        assert accept_lang == TEST_ACCEPT_LANGUAGE

    def test_extract_accept_encoding(self) -> None:
        extractor = HeadersExtractor()
        request = RequestFactory.create()
        accept_enc = extractor.extract_accept_encoding(request)

        assert accept_enc == TEST_ACCEPT_ENCODING

    def test_compute_headers_hash(self) -> None:
        extractor = HeadersExtractor(hash_length = 16)
        request = RequestFactory.create()
        headers_hash = extractor.compute_headers_hash(request)

        assert len(headers_hash) == 16
        assert headers_hash.isalnum()

    def test_headers_hash_deterministic(self) -> None:
        extractor = HeadersExtractor()
        request1 = RequestFactory.create()
        request2 = RequestFactory.create()

        hash1 = extractor.compute_headers_hash(request1)
        hash2 = extractor.compute_headers_hash(request2)

        assert hash1 == hash2

    def test_headers_hash_different_headers(self) -> None:
        extractor = HeadersExtractor()
        request1 = RequestFactory.create(headers = {"user-agent": "Firefox/1.0"})
        request2 = RequestFactory.create(headers = {"user-agent": "Chrome/1.0"})

        hash1 = extractor.compute_headers_hash(request1)
        hash2 = extractor.compute_headers_hash(request2)

        assert hash1 != hash2

    @pytest.mark.parametrize("use_header_order", [True, False])
    def test_headers_hash_with_order(self, use_header_order: bool) -> None:
        extractor = HeadersExtractor(use_header_order = use_header_order)
        request, reordered = RequestFactory.create(), RequestFactory.create()
        reordered.scope["headers"].reverse()

        first = extractor.compute_headers_hash(request)
        second = extractor.compute_headers_hash(reordered)

        assert (first != second) is use_header_order

    def test_headers_hash_ignores_headers_that_come_and_go(self) -> None:
        extractor = HeadersExtractor(use_header_order = True)
        first_visit = RequestFactory.create()
        next_visit = RequestFactory.create(
            headers = {
                "cookie": "theme=dark",
                "referer": "http://test/"
            }
        )

        assert extractor.compute_headers_hash(
            first_visit
        ) == extractor.compute_headers_hash(next_visit)

    def test_extract_all(self) -> None:
        extractor = HeadersExtractor()
        request = RequestFactory.create()
        data = extractor.extract_all(request)

        assert data == {
            "user_agent": TEST_USER_AGENT,
            "accept_language": TEST_ACCEPT_LANGUAGE,
            "accept_encoding": TEST_ACCEPT_ENCODING,
            "headers_hash": extractor.compute_headers_hash(request),
        }


class TestAuthExtractor:
    """
    Tests for authentication identifier extraction
    """
    def test_extract_jwt_bearer_token(self) -> None:
        extractor = AuthExtractor(hash_identifiers = False)
        request = RequestFactory.with_auth(auth_type = "bearer", token = TEST_JWT_TOKEN)
        identifier = extractor.extract(request)

        assert identifier == "user_123"

    def test_extract_jwt_bearer_token_hashed(self) -> None:
        extractor = AuthExtractor(hash_identifiers = True, hash_length = 16)
        request = RequestFactory.with_auth(auth_type = "bearer", token = TEST_JWT_TOKEN)
        identifier = extractor.extract(request)

        assert identifier is not None
        assert len(identifier) == 16
        assert identifier != "user_123"

    def test_extract_api_key_header(self) -> None:
        extractor = AuthExtractor(hash_identifiers = False)
        request = RequestFactory.with_auth(auth_type = "api_key", token = TEST_API_KEY)
        identifier = extractor.extract(request)

        assert identifier == TEST_API_KEY

    def test_extract_api_key_query_param(self) -> None:
        extractor = AuthExtractor(hash_identifiers = False)
        request = RequestFactory.create(query_params = {"api_key": TEST_API_KEY})
        identifier = extractor.extract(request)

        assert identifier == TEST_API_KEY

    def test_extract_session_cookie(self) -> None:
        extractor = AuthExtractor(hash_identifiers = False)
        request = RequestFactory.create(cookies = {"session_id": TEST_SESSION_ID})
        identifier = extractor.extract(request)

        assert identifier == TEST_SESSION_ID

    @pytest.mark.parametrize(
        ("left_out",
         "identifier"),
        [
            ([],
             "user_123"),
            (["authorization"],
             "header-key"),
            (["authorization",
              "x-api-key"],
             "query-key"),
        ],
        ids = ["token first",
               "then the key in the header",
               "then the key in the URL"],
    )
    def test_first_of_several_credentials_counts(
        self,
        left_out: list[str],
        identifier: str,
    ) -> None:
        extractor = AuthExtractor(hash_identifiers = False)
        headers = {
            "authorization": f"Bearer {TEST_JWT_TOKEN}",
            "x-api-key": "header-key",
        }
        request = RequestFactory.create(
            headers = headers | dict.fromkeys(left_out),
            query_params = {"api_key": "query-key"},
            cookies = {"session_id": TEST_SESSION_ID},
        )

        assert extractor.extract(request) == identifier

    @pytest.mark.parametrize(
        ("header",
         "identifier"),
        [
            ("bearer {}",
             "user_123"),
            ("BEARER {}",
             "user_123"),
            ("Bearer  {} ",
             "user_123"),
            ("Basic {}",
             None),
            ("Bearer{}",
             None),
            ("{}",
             None),
        ],
    )
    def test_token_is_found_behind_any_spelling_of_its_scheme(
        self,
        header: str,
        identifier: str | None,
    ) -> None:
        extractor = AuthExtractor(hash_identifiers = False)
        request = RequestFactory.create(
            headers = {"authorization": header.format(TEST_JWT_TOKEN)}
        )

        assert extractor.extract(request) == identifier

    def test_extract_no_auth(self) -> None:
        extractor = AuthExtractor()
        request = RequestFactory.create()
        identifier = extractor.extract(request)

        assert identifier is None

    def test_is_authenticated_true(self) -> None:
        extractor = AuthExtractor(jwt_secret = TEST_JWT_SECRET)
        request = RequestFactory.with_auth(auth_type = "bearer", token = signed_token())

        assert extractor.is_authenticated(request) is True

    def test_is_authenticated_false(self) -> None:
        extractor = AuthExtractor()
        request = RequestFactory.create()

        assert extractor.is_authenticated(request) is False

    @pytest.mark.parametrize("secret", [None, TEST_JWT_SECRET])
    @pytest.mark.parametrize(
        ("auth_type",
         "credential"),
        [
            ("bearer",
             TEST_JWT_TOKEN),
            ("api_key",
             TEST_API_KEY),
        ],
    )
    def test_unchecked_credential_is_not_authenticated(
        self,
        secret: str | None,
        auth_type: str,
        credential: str,
    ) -> None:
        extractor = AuthExtractor(jwt_secret = secret)
        request = RequestFactory.with_auth(auth_type = auth_type, token = credential)

        assert extractor.is_authenticated(request) is False

    @pytest.mark.parametrize(
        "token",
        [
            signed_token(aud = "web"),
            signed_token(iss = "https://id.test"),
            signed_token(subject = 42),
        ],
        ids = ["audience",
               "issuer",
               "numeric subject"],
    )
    def test_signed_token_is_accepted_with_other_claims(self, token: str) -> None:
        extractor = AuthExtractor(jwt_secret = TEST_JWT_SECRET)

        assert extractor.is_authenticated(RequestFactory.with_auth(token = token))

    @pytest.mark.parametrize(
        "token",
        [
            signed_token(exp = 1),
            signed_token(secret = "x" * 32),
            signed_token(subject = ""),
            signed_token(subject = None),
        ],
        ids = ["expired",
               "other secret",
               "empty subject",
               "null subject"],
    )
    def test_signed_token_is_rejected(self, token: str) -> None:
        extractor = AuthExtractor(jwt_secret = TEST_JWT_SECRET)

        assert not extractor.is_authenticated(RequestFactory.with_auth(token = token))

    def test_invalid_jwt_format(self) -> None:
        extractor = AuthExtractor(hash_identifiers = False)
        request = RequestFactory.with_auth(
            auth_type = "bearer",
            token = "invalid"  # noqa: S106
        )
        identifier = extractor.extract(request)

        assert identifier is None

    def test_jwt_without_sub_claim(self) -> None:
        extractor = AuthExtractor(hash_identifiers = False)
        token_no_sub = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJleHAiOjk5OTk5OTk5OTl9.signature"
        request = RequestFactory.with_auth(auth_type = "bearer", token = token_no_sub)
        identifier = extractor.extract(request)

        assert identifier == "" or identifier is None


class TestCompositeFingerprinter:
    """
    Tests for composite fingerprint extraction
    """
    @pytest.mark.asyncio
    async def test_normal_level_extraction(self) -> None:
        fingerprinter = CompositeFingerprinter(level = FingerprintLevel.NORMAL)
        request = RequestFactory.with_auth()
        fp = await fingerprinter.extract(request)

        assert fp.ip == TEST_IP_V4
        assert fp.user_agent == TEST_USER_AGENT
        assert fp.auth_identifier is not None
        assert fp.accept_language is None
        assert fp.tls_fingerprint is None

    @pytest.mark.asyncio
    async def test_relaxed_level_extraction(self) -> None:
        fingerprinter = CompositeFingerprinter(level = FingerprintLevel.RELAXED)
        request = RequestFactory.with_auth()
        fp = await fingerprinter.extract(request)

        assert fp.ip == TEST_IP_V4
        assert fp.user_agent is None
        assert fp.auth_identifier is not None

    @pytest.mark.asyncio
    async def test_strict_level_extraction(self) -> None:
        fingerprinter = CompositeFingerprinter(level = FingerprintLevel.STRICT)
        request = RequestFactory.with_auth()
        fp = await fingerprinter.extract(request)

        assert fp.ip == TEST_IP_V4
        assert fp.user_agent == TEST_USER_AGENT
        assert fp.accept_language == TEST_ACCEPT_LANGUAGE
        assert fp.accept_encoding == TEST_ACCEPT_ENCODING
        assert fp.headers_hash is not None

    @pytest.mark.asyncio
    async def test_custom_level_ip_only(self) -> None:
        fingerprinter = CompositeFingerprinter(
            level = FingerprintLevel.CUSTOM,
            use_ip = True,
            use_user_agent = False,
            use_auth = False,
        )
        request = RequestFactory.with_auth()
        fp = await fingerprinter.extract(request)

        assert fp.ip == TEST_IP_V4
        assert fp.user_agent is None
        assert fp.auth_identifier is None

    @pytest.mark.asyncio
    @pytest.mark.parametrize("from_settings", [True, False])
    @pytest.mark.parametrize(
        ("level",
         "is_part"),
        [(FingerprintLevel.STRICT,
          True),
         (FingerprintLevel.NORMAL,
          False)],
    )
    async def test_header_order_is_part_of_the_strict_level(
        self,
        level: FingerprintLevel,
        is_part: bool,
        from_settings: bool,
    ) -> None:
        fingerprinter = CompositeFingerprinter(level = level)
        if from_settings:
            settings = FingerprintSettings(LEVEL = level)
            fingerprinter = CompositeFingerprinter.from_settings(settings)

        request, reordered = RequestFactory.create(), RequestFactory.create()
        reordered.scope["headers"].reverse()
        first = await fingerprinter.extract(request)
        second = await fingerprinter.extract(reordered)

        assert (first.headers_hash != second.headers_hash) is is_part

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "level",
        [
            FingerprintLevel.RELAXED,
            FingerprintLevel.NORMAL,
            FingerprintLevel.STRICT,
            FingerprintLevel.CUSTOM,
        ],
    )
    async def test_setting_replaces_one_component_of_every_level(
        self,
        level: FingerprintLevel,
    ) -> None:
        settings = FingerprintSettings(
            LEVEL = level,
            USE_USER_AGENT = False,
            USE_AUTH = False,
            USE_ACCEPT_HEADERS = True,
        )
        fingerprinter = CompositeFingerprinter.from_settings(settings)

        fp = await fingerprinter.extract(RequestFactory.with_auth())

        assert (fp.user_agent, fp.auth_identifier) == (None, None)
        assert fp.accept_language == TEST_ACCEPT_LANGUAGE
        assert fp.ip == TEST_IP_V4

    @pytest.mark.parametrize("level", list(FingerprintLevel))
    def test_level_decides_about_components_that_were_not_set(
        self,
        level: FingerprintLevel,
    ) -> None:
        plain = CompositeFingerprinter.from_settings(FingerprintSettings(LEVEL = level))
        changed = CompositeFingerprinter.from_settings(
            FingerprintSettings(LEVEL = level,
                                USE_GEO = True)
        )

        def components(fingerprinter: CompositeFingerprinter) -> dict[str, bool]:
            return {
                name: used
                for name, used in vars(fingerprinter).items()
                if name.startswith("use_")
            }

        assert components(changed) == {**components(plain), "use_geo": True}

    def test_warns_when_the_address_is_not_used(
        self,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        CompositeFingerprinter()
        assert caplog.records == []

        CompositeFingerprinter(use_ip = False)
        assert "USE_IP" in caplog.text

    @pytest.mark.asyncio
    async def test_tls_fingerprint_extraction(self) -> None:
        fingerprinter = CompositeFingerprinter(level = FingerprintLevel.STRICT)
        request = RequestFactory.create(headers = {"X-JA3-Fingerprint": "abc123hash"})
        fp = await fingerprinter.extract(request)

        assert fp.tls_fingerprint == "abc123hash"

    @pytest.mark.asyncio
    async def test_geo_asn_extraction(self) -> None:
        fingerprinter = CompositeFingerprinter(level = FingerprintLevel.STRICT)
        request = RequestFactory.create(headers = {"X-Client-ASN": "AS12345"})
        fp = await fingerprinter.extract(request)

        assert fp.geo_asn == "AS12345"

    @pytest.mark.asyncio
    async def test_cloudflare_country_header(self) -> None:
        fingerprinter = CompositeFingerprinter(level = FingerprintLevel.STRICT)
        request = RequestFactory.create(headers = {"CF-IPCountry": "US"})
        fp = await fingerprinter.extract(request)

        assert fp.geo_asn == "US"

    @pytest.mark.asyncio
    async def test_records_whether_the_credential_was_verified(self) -> None:
        settings = FingerprintSettings(JWT_SECRET = TEST_JWT_SECRET)
        fingerprinter = CompositeFingerprinter.from_settings(settings)

        signed = await fingerprinter.extract(
            RequestFactory.with_auth(token = signed_token())
        )
        api_key = await fingerprinter.extract(
            RequestFactory.with_auth(auth_type = "api_key",
                                     token = TEST_API_KEY)
        )

        assert signed.auth_verified is True
        assert api_key.auth_verified is False
        assert api_key.auth_identifier is not None

    @pytest.mark.asyncio
    async def test_only_configured_algorithms_are_accepted(self) -> None:
        settings = FingerprintSettings(
            JWT_SECRET = TEST_JWT_SECRET,
            JWT_ALGORITHMS = ["HS512"],
        )
        fingerprinter = CompositeFingerprinter.from_settings(settings)

        fingerprint = await fingerprinter.extract(
            RequestFactory.with_auth(token = signed_token())
        )

        assert fingerprint.auth_verified is False

    def test_is_authenticated_method(self) -> None:
        fingerprinter = CompositeFingerprinter(
            level = FingerprintLevel.NORMAL,
            auth_extractor = AuthExtractor(jwt_secret = TEST_JWT_SECRET),
        )
        auth_request = RequestFactory.with_auth(token = signed_token())
        anon_request = RequestFactory.create()

        assert fingerprinter.is_authenticated(auth_request) is True
        assert fingerprinter.is_authenticated(anon_request) is False

    @pytest.mark.asyncio
    async def test_from_settings(self) -> None:
        settings = FingerprintSettings(
            LEVEL = FingerprintLevel.NORMAL,
            USE_IP = True,
            USE_USER_AGENT = True,
            USE_ACCEPT_HEADERS = False,
            USE_AUTH = True,
            IPV6_PREFIX_LENGTH = 64,
        )
        fingerprinter = CompositeFingerprinter.from_settings(settings)

        request = RequestFactory.with_auth()
        fp = await fingerprinter.extract(request)

        assert fp.ip is not None
        assert fp.user_agent is not None


class TestFingerprintDataCompositeKey:
    """
    Tests for composite key generation from fingerprint data
    """
    @pytest.mark.asyncio
    async def test_composite_key_relaxed_anonymous(self) -> None:
        fingerprinter = CompositeFingerprinter(level = FingerprintLevel.RELAXED)
        request = RequestFactory.create()
        fp = await fingerprinter.extract(request)

        key = fp.to_composite_key(FingerprintLevel.RELAXED)
        assert key == TEST_IP_V4

    @pytest.mark.asyncio
    async def test_composite_key_relaxed_authenticated(self) -> None:
        fingerprinter = CompositeFingerprinter(level = FingerprintLevel.RELAXED)
        request = RequestFactory.with_auth()
        fp = await fingerprinter.extract(request)

        key = fp.to_composite_key(FingerprintLevel.RELAXED)
        assert TEST_IP_V4 in key
        assert ":" in key

    @pytest.mark.asyncio
    async def test_composite_key_normal(self) -> None:
        fingerprinter = CompositeFingerprinter(level = FingerprintLevel.NORMAL)
        request = RequestFactory.with_auth()
        fp = await fingerprinter.extract(request)

        key = fp.to_composite_key(FingerprintLevel.NORMAL)
        parts = key.split(":")

        assert len(parts) == 3
        assert parts[0] == TEST_IP_V4
        assert TEST_USER_AGENT in parts[1]

    @pytest.mark.asyncio
    async def test_composite_key_strict(self) -> None:
        fingerprinter = CompositeFingerprinter(level = FingerprintLevel.STRICT)
        request = RequestFactory.with_auth()
        fp = await fingerprinter.extract(request)

        key = fp.to_composite_key(FingerprintLevel.STRICT)
        parts = key.split(":")

        assert len(parts) == 8

    @pytest.mark.asyncio
    async def test_composite_key_deterministic(self) -> None:
        fingerprinter = CompositeFingerprinter(level = FingerprintLevel.NORMAL)
        request = RequestFactory.with_auth()

        fp1 = await fingerprinter.extract(request)
        fp2 = await fingerprinter.extract(request)

        key1 = fp1.to_composite_key(FingerprintLevel.NORMAL)
        key2 = fp2.to_composite_key(FingerprintLevel.NORMAL)

        assert key1 == key2
