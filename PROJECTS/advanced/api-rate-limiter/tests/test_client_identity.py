"""
ⒸAngelaMos | 2026
test_client_identity.py

Tests for whose budget a request is charged to

Every test sends real HTTP requests and counts how many get through,
because the question is what an attacker who controls every header can
achieve. Except for the key functions, RateLimitMiddleware limits them.

Tests:
  Unverified headers - rotating any of them keeps one budget
  Token subjects - every text is counted, valid or not
  Signed tokens - each verified user has exactly one budget, and the
    limiter agrees with HTTPBearer on who is signed in
  IP_LIMIT_MULTIPLIER - splits an address between its clients, and
    settings decide who counts as one of them
  Key functions - decide who shares a budget, in every integration
  Proxy headers - spoofed addresses do not open new budgets, unless
    the header was trusted without naming a proxy
"""
from __future__ import annotations

import base64
import json
from collections.abc import Callable
from itertools import permutations

import pytest
from fastapi import Depends, FastAPI, Request
from fastapi.security import HTTPBearer

from fastapi_420.config import FingerprintSettings, RateLimiterSettings
from fastapi_420.dependencies import RateLimitDep
from fastapi_420.limiter import RateLimiter
from fastapi_420.middleware import RateLimitMiddleware
from fastapi_420.storage import MemoryStorage
from fastapi_420.types import FingerprintLevel

from tests.conftest import (
    TEST_JWT_SECRET,
    TEST_USER_AGENT,
    RequestFactory,
    get_statuses,
    signed_token,
)


pytestmark = pytest.mark.usefixtures("frozen_time")

LIMIT = 5
ATTEMPTS = 50
LOGIN = "/auth/login"
PROXY = "10.0.0.5"

LEVELS = [
    FingerprintLevel.RELAXED,
    FingerprintLevel.NORMAL,
    FingerprintLevel.STRICT,
]
ROTATED_HEADERS = {
    "User-Agent": "agent-{}",
    "Accept-Language": "en-{}",
    "X-API-Key": "key-{}",
    "Cookie": "session_id=session-{}",
    "X-JA3-Fingerprint": "ja3-{}",
    "X-Client-ASN": "AS{}",
}


def unsigned_token(subject: str) -> str:
    """
    Create a token anyone can write, with a signature that proves nothing
    """
    payload = base64.urlsafe_b64encode(json.dumps({"sub": subject}).encode())
    return f"header.{payload.decode().rstrip('=')}.signature"


def create_login_app(**fingerprint: object) -> FastAPI:
    """
    Create an app whose login route is limited by the middleware
    """
    app = FastAPI()

    @app.post(LOGIN)
    async def login() -> dict[str, bool]:
        return {"ok": True}

    settings = RateLimiterSettings(
        LOG_VIOLATIONS = False,
        fingerprint = FingerprintSettings(**fingerprint),
    )
    app.add_middleware(
        RateLimitMiddleware,
        limiter = RateLimiter(settings,
                              MemoryStorage()),
        default_limit = f"{LIMIT}/minute",
    )
    return app


async def count_allowed(
    app: FastAPI,
    headers_for: Callable[[int],
                          dict[str,
                               str]],
    attempts: int = ATTEMPTS,
    **options: str,
) -> int:
    """
    Count successful logins when every attempt sends its own headers
    """
    allowed = 0
    for attempt in range(attempts):
        statuses = await get_statuses(
            app,
            [LOGIN],
            method = "POST",
            headers = {
                "User-Agent": TEST_USER_AGENT,
                **headers_for(attempt)
            },
            **options,
        )
        allowed += statuses.count(200)
    return allowed


def bearer(token: str) -> Callable[[int], dict[str, str]]:
    """
    Send the same token with every attempt
    """
    return lambda _: {"Authorization": f"Bearer {token}"}


class TestUnverifiedHeaders:
    """
    Tests that text a client can change earns no new budget by default
    """
    @pytest.mark.asyncio
    @pytest.mark.parametrize("level", LEVELS)
    @pytest.mark.parametrize("header", sorted(ROTATED_HEADERS))
    async def test_rotating_a_header_keeps_one_budget(
        self,
        level: FingerprintLevel,
        header: str,
    ) -> None:
        app = create_login_app(LEVEL = level)
        value = ROTATED_HEADERS[header]

        assert await count_allowed(app, lambda i: {header: value.format(i)}) == LIMIT

    @pytest.mark.asyncio
    @pytest.mark.parametrize("level", LEVELS)
    async def test_rotating_an_unsigned_token_keeps_one_budget(
        self,
        level: FingerprintLevel,
    ) -> None:
        app = create_login_app(LEVEL = level)

        allowed = await count_allowed(
            app,
            lambda i: {"Authorization": f"Bearer {unsigned_token(f'user-{i}')}"},
        )

        assert allowed == LIMIT

    @pytest.mark.asyncio
    @pytest.mark.parametrize("level", LEVELS)
    async def test_adding_another_header_keeps_one_budget(
        self,
        level: FingerprintLevel,
    ) -> None:
        app = create_login_app(LEVEL = level)

        assert await count_allowed(app, lambda i: {f"X-Header-{i}": "1"}) == LIMIT

    @pytest.mark.asyncio
    async def test_rotating_the_api_key_parameter_keeps_one_budget(self) -> None:
        app = create_login_app()
        paths = [f"{LOGIN}?api_key=key-{i}" for i in range(ATTEMPTS)]

        statuses = await get_statuses(app, paths, method = "POST")

        assert statuses.count(200) == LIMIT

    @pytest.mark.asyncio
    async def test_two_addresses_have_two_budgets(self) -> None:
        app = create_login_app()

        for client_ip in ("198.51.100.1", "198.51.100.2"):
            allowed = await count_allowed(app, lambda _: {}, client_ip = client_ip)
            assert allowed == LIMIT

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("prefix_length",
         "allowed"),
        [(64,
          [LIMIT,
           LIMIT]),
         (48,
          [LIMIT,
           0])],
    )
    async def test_ipv6_network_has_one_budget(
        self,
        prefix_length: int,
        allowed: list[int],
    ) -> None:
        app = create_login_app(IPV6_PREFIX_LENGTH = prefix_length)

        counted = [
            await count_allowed(app, lambda _: {},
                                client_ip = client_ip)
            for client_ip in ("2001:db8:1:1::1", "2001:db8:1:2::1")
        ]

        assert counted == allowed

    @pytest.mark.asyncio
    async def test_clients_do_not_share_when_addresses_are_not_used(self) -> None:
        app = create_login_app(LEVEL = FingerprintLevel.CUSTOM, USE_IP = False)

        allowed = [
            await count_allowed(app, lambda _, agent = agent: {"User-Agent": agent})
            for agent in "ab"
        ]

        assert allowed == [LIMIT, LIMIT]


class TestTokenSubjects:
    """
    Tests for what a token may name as its subject
    """
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("secret",
         "create_token"),
        [(None,
          unsigned_token),
         (TEST_JWT_SECRET,
          signed_token)],
        ids = ["unsigned",
               "signed"],
    )
    async def test_subject_that_is_not_valid_text_is_counted(
        self,
        secret: str | None,
        create_token: Callable[[str],
                               str],
    ) -> None:
        app = create_login_app(JWT_SECRET = secret)

        assert await count_allowed(app, bearer(create_token("\ud800"))) == LIMIT


class TestSignedTokens:
    """
    Tests for budgets owned by users whose token was verified
    """
    @pytest.mark.asyncio
    async def test_users_behind_one_address_do_not_share(self) -> None:
        app = create_login_app(JWT_SECRET = TEST_JWT_SECRET)

        for subject in ("alice", "bob"):
            token = signed_token(subject)
            assert await count_allowed(app, bearer(token)) == LIMIT

    @pytest.mark.asyncio
    async def test_user_keeps_one_budget_across_addresses(self) -> None:
        app = create_login_app(JWT_SECRET = TEST_JWT_SECRET)
        headers = bearer(signed_token("alice"))

        first = await count_allowed(app, headers, client_ip = "198.51.100.1")
        second = await count_allowed(app, headers, client_ip = "198.51.100.2")

        assert (first, second) == (LIMIT, 0)

    @pytest.mark.asyncio
    async def test_tokens_with_another_signature_share_the_address(self) -> None:
        app = create_login_app(JWT_SECRET = TEST_JWT_SECRET)

        allowed = await count_allowed(
            app,
            lambda i:
            {"Authorization": f"Bearer {signed_token(f'user-{i}', 'x' * 32)}"},
        )

        assert allowed == LIMIT

    @pytest.mark.asyncio
    async def test_verified_user_is_not_charged_to_the_address(self) -> None:
        app = create_login_app(JWT_SECRET = TEST_JWT_SECRET)

        anonymous = await count_allowed(app, lambda _: {})
        verified = await count_allowed(app, bearer(signed_token("alice", aud = "web")))

        assert (anonymous, verified) == (LIMIT, LIMIT)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("header", ["X-API-Key", "Cookie"])
    async def test_made_up_credentials_beside_a_token_open_no_budget(
        self,
        header: str,
    ) -> None:
        app = create_login_app(JWT_SECRET = TEST_JWT_SECRET)
        token = {"Authorization": f"Bearer {signed_token('alice')}"}
        value = ROTATED_HEADERS[header]

        allowed = await count_allowed(app, lambda i: token | {header: value.format(i)})

        assert allowed == LIMIT

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("spelling",
         "signed_in"),
        [
            ("Bearer {}",
             True),
            ("bearer {}",
             True),
            ("BEARER {}",
             True),
            ("Bearer  {}",
             True),
            ("Basic {}",
             False),
            ("{}",
             False),
        ],
    )
    async def test_user_of_the_app_is_a_user_of_the_limiter(
        self,
        spelling: str,
        signed_in: bool,
    ) -> None:
        header = {"Authorization": spelling.format(signed_token("alice"))}
        app = create_login_app(JWT_SECRET = TEST_JWT_SECRET)

        await count_allowed(app, lambda _: {})
        allowed = await count_allowed(app, lambda _: header)
        authenticate = HTTPBearer(auto_error = False)
        credentials = await authenticate(RequestFactory.create(headers = header))

        assert (credentials is not None) is signed_in
        assert allowed == (LIMIT if signed_in else 0)


class TestAddressMultiplier:
    """
    Tests for sharing one address between the clients behind it
    """
    @pytest.mark.asyncio
    async def test_clients_split_the_address_up_to_its_ceiling(self) -> None:
        app = create_login_app(IP_LIMIT_MULTIPLIER = 4)

        allowed = [
            await count_allowed(app, lambda _, agent = agent: {"User-Agent": agent},
                                8) for agent in "abcdefg"
        ]

        assert allowed == [5, 5, 5, 5, 0, 0, 0]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("variable",
         "value",
         "header",
         "allowed"),
        [
            ("RATELIMIT_FP_USE_USER_AGENT",
             "false",
             "User-Agent",
             [5,
              0,
              0]),
            (
                "RATELIMIT_FP_USE_ACCEPT_HEADERS",
                "true",
                "Accept-Language",
                [5,
                 5,
                 5],
            ),
        ],
    )
    async def test_setting_changes_who_counts_as_one_client(
        self,
        monkeypatch: pytest.MonkeyPatch,
        variable: str,
        value: str,
        header: str,
        allowed: list[int],
    ) -> None:
        monkeypatch.setenv(variable, value)
        app = create_login_app(IP_LIMIT_MULTIPLIER = 4)

        counted = [
            await count_allowed(app, lambda _, text = text: {header: text})
            for text in ("first", "second", "third")
        ]

        assert counted == allowed

    @pytest.mark.asyncio
    async def test_blocked_client_does_not_use_up_the_address(self) -> None:
        app = create_login_app(IP_LIMIT_MULTIPLIER = 2)

        noisy = await count_allowed(app, lambda _: {"User-Agent": "noisy"})
        quiet = await count_allowed(app, lambda _: {"User-Agent": "quiet"})

        assert (noisy, quiet) == (LIMIT, LIMIT)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("multiplier", [1, 4])
    async def test_script_that_shuffles_its_headers_ends_at_the_ceiling(
        self,
        multiplier: int,
    ) -> None:
        app = create_login_app(
            LEVEL = FingerprintLevel.STRICT,
            IP_LIMIT_MULTIPLIER = multiplier,
        )
        names = ["Accept-Language", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-CH-UA"]
        orders = [dict.fromkeys(order, "x") for order in permutations(names)]

        allowed = await count_allowed(app, orders.__getitem__, len(orders))

        assert allowed == LIMIT * multiplier


class TestKeyFunctions:
    """
    Tests for a key_func, which names the owner in place of the address
    """
    @staticmethod
    def create_app(integration: str) -> FastAPI:
        """
        Create an app that limits its login by the X-Partner header
        """
        def get_partner(request: Request) -> str:
            return request.headers["X-Partner"]

        async def login(request: Request) -> dict[str, bool]:
            return {"ok": True}

        limiter = RateLimiter(
            RateLimiterSettings(LOG_VIOLATIONS = False),
            MemoryStorage(),
        )
        rule = f"{LIMIT}/minute"
        dependencies = []
        app = FastAPI()

        if integration == "middleware":
            app.add_middleware(
                RateLimitMiddleware,
                limiter = limiter,
                default_limit = rule,
                key_func = get_partner,
            )
        elif integration == "decorator":
            login = limiter.limit(rule, key_func = get_partner)(login)
        else:
            limit = RateLimitDep(rule, limiter = limiter, key_func = get_partner)
            dependencies.append(Depends(limit))

        app.add_api_route(LOGIN, login, methods = ["POST"], dependencies = dependencies)
        return app

    @pytest.mark.asyncio
    @pytest.mark.parametrize("integration", ["middleware", "decorator", "dependency"])
    async def test_key_has_one_budget_across_addresses(self, integration: str) -> None:
        app = self.create_app(integration)
        acme, globex = ({"X-Partner": name} for name in ("acme", "globex"))

        first = await count_allowed(app, lambda _: acme, client_ip = "198.51.100.1")
        second = await count_allowed(app, lambda _: acme, client_ip = "198.51.100.2")
        other = await count_allowed(app, lambda _: globex, client_ip = "198.51.100.1")

        assert (first, second, other) == (LIMIT, 0, LIMIT)


class TestProxyHeaders:
    """
    Tests for clients that lie about their address behind a proxy
    """
    @pytest.mark.asyncio
    async def test_spoofed_entry_before_the_real_address_is_ignored(self) -> None:
        app = create_login_app(TRUST_X_FORWARDED_FOR = True)

        allowed = await count_allowed(
            app,
            lambda i: {"X-Forwarded-For": f"198.51.100.{i}, 203.0.113.7"},
            client_ip = PROXY,
        )

        assert allowed == LIMIT

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("proxies",
         "allowed"),
        [([PROXY],
          LIMIT),
         ([],
          ATTEMPTS)],
        ids = ["proxy named",
               "no proxy named"],
    )
    async def test_client_without_a_proxy_is_believed_only_if_none_was_named(
        self,
        proxies: list[str],
        allowed: int,
    ) -> None:
        app = create_login_app(TRUST_X_FORWARDED_FOR = True, TRUSTED_PROXIES = proxies)

        counted = await count_allowed(
            app,
            lambda i: {"X-Forwarded-For": f"198.51.100.{i}"},
            client_ip = "203.0.113.66",
        )

        assert counted == allowed

    @pytest.mark.asyncio
    @pytest.mark.parametrize("forwarded", [None, "203.0.113.7", "unix:"])
    @pytest.mark.parametrize("trust_x_forwarded_for", [True, False])
    async def test_made_up_real_ip_opens_no_budget(
        self,
        trust_x_forwarded_for: bool,
        forwarded: str | None,
    ) -> None:
        app = create_login_app(
            TRUST_X_FORWARDED_FOR = trust_x_forwarded_for,
            TRUSTED_PROXIES = [PROXY],
        )
        from_proxy = {"X-Forwarded-For": forwarded} if forwarded else {}

        allowed = await count_allowed(
            app,
            lambda i: from_proxy | {"X-Real-IP": f"198.51.100.{i}"},
            client_ip = PROXY,
        )

        assert allowed == LIMIT

    @pytest.mark.asyncio
    async def test_reconnecting_from_another_port_keeps_the_budget(self) -> None:
        app = create_login_app(TRUST_X_FORWARDED_FOR = True, TRUSTED_PROXIES = [PROXY])

        allowed = await count_allowed(
            app,
            lambda i: {"X-Forwarded-For": f"203.0.113.7:{50000 + i}"},
            client_ip = PROXY,
        )

        assert allowed == LIMIT
