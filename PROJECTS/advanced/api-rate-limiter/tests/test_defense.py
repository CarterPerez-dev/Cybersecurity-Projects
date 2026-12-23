"""
ⒸAngelaMos | 2026
test_defense.py

Tests for the circuit breaker and the three defense layers

Tests:
  CircuitBreaker - opens on volume, closes when the recovery time and
    the window are both over, opens again on the next flood
  Open circuit - who gets through in adaptive mode, and that nobody
    does in lockdown mode
  Shared budget - what one client can do to the others, how large the
    cap of an endpoint is, and which key sets another one
  Without a limiter - what the layers leave to their caller
  Defended limiter - the settings take effect in a real app
"""
from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any

import pytest
import time_machine
from fakeredis import FakeServer
from fastapi import Depends, FastAPI, Request
from pydantic import ValidationError
from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import Host, Mount, Router

from fastapi_420.config import (
    DefenseSettings,
    FingerprintSettings,
    RateLimiterSettings,
)
from fastapi_420.defense import CircuitBreaker, LayeredDefense
from fastapi_420.dependencies import RateLimitDep, ScopedRateLimiter
from fastapi_420.exceptions import (
    HTTP_420_ENHANCE_YOUR_CALM,
    EnhanceYourCalm,
    StorageError,
)
from fastapi_420.fingerprinting import CompositeFingerprinter
from fastapi_420.limiter import RateLimiter
from fastapi_420.middleware import RateLimitMiddleware
from fastapi_420.storage import MemoryStorage, RedisStorage, Storage
from fastapi_420.types import Algorithm, DefenseMode, WindowState

from tests.conftest import (
    CIRCUIT_RECOVERY,
    CIRCUIT_WINDOW,
    FAKE_REDIS_URL,
    FROZEN_TIME,
    TEST_API_KEY,
    TEST_JWT_SECRET,
    WINDOW_HOUR,
    FingerprintFactory,
    RequestFactory,
    RuleFactory,
    get_responses,
    get_statuses,
    hide,
    rewrite,
    signed_token,
)


pytestmark = pytest.mark.usefixtures("frozen_time")

THRESHOLD = 10
FLOOD = 100


class SlowStorage(MemoryStorage):
    """
    Storage that answers once several requests are waiting for it
    """
    def __init__(self, parties: int) -> None:
        super().__init__()
        self.barrier = asyncio.Barrier(parties)

    async def get_window_state(self, key: str, window_seconds: int) -> WindowState:
        """
        Wait for the other requests, then answer
        """
        await self.barrier.wait()
        return await super().get_window_state(key, window_seconds)


class LateStorage(MemoryStorage):
    """
    Storage whose answer takes a while to arrive
    """
    def __init__(self, clock: time_machine.Traveller, delay: float) -> None:
        super().__init__()
        self.clock = clock
        self.delay = delay

    async def get_window_state(self, key: str, window_seconds: int) -> WindowState:
        """
        Read the state, and let the clock run on before it is returned
        """
        state = await super().get_window_state(key, window_seconds)
        self.clock.shift(self.delay)
        return state


def create_breaker() -> CircuitBreaker:
    """
    Create a circuit breaker that opens after a few requests
    """
    return CircuitBreaker(
        threshold = THRESHOLD,
        window_seconds = CIRCUIT_WINDOW,
        recovery_time = CIRCUIT_RECOVERY,
    )


async def send(
    breaker: CircuitBreaker,
    storage: MemoryStorage,
    requests: int,
) -> int:
    """
    Send requests past the breaker and count the ones it lets through
    """
    allowed = 0
    for _ in range(requests):
        if await breaker.check(storage):
            await breaker.record_request(storage)
            allowed += 1
    return allowed


class TestCircuitBreaker:
    """
    Tests for opening and closing the circuit
    """
    @pytest.mark.asyncio
    async def test_flood_opens_the_circuit(self) -> None:
        breaker = create_breaker()

        allowed = await send(breaker, MemoryStorage(), FLOOD)

        assert allowed == THRESHOLD
        assert breaker.is_open is True

    @pytest.mark.asyncio
    async def test_every_flood_is_stopped(
        self,
        frozen_time: time_machine.Traveller,
    ) -> None:
        breaker, storage = create_breaker(), MemoryStorage()

        allowed = []
        for delay in (0, CIRCUIT_WINDOW, WINDOW_HOUR):
            frozen_time.move_to(FROZEN_TIME + delay)
            allowed.append(await send(breaker, storage, FLOOD))

        assert allowed == [THRESHOLD] * 3
        assert breaker.current_state.failure_count == 3

    @pytest.mark.asyncio
    async def test_circuit_stays_open_while_the_window_is_still_full(
        self,
        frozen_time: time_machine.Traveller,
    ) -> None:
        breaker, storage = create_breaker(), MemoryStorage()
        await send(breaker, storage, FLOOD)

        frozen_time.move_to(FROZEN_TIME + CIRCUIT_RECOVERY + 1)

        assert await send(breaker, storage, FLOOD) == 0
        assert breaker.is_open is True
        assert breaker.current_state.failure_count == 1

    @pytest.mark.asyncio
    async def test_answer_that_arrives_in_the_next_window_is_about_the_last_one(
        self,
        frozen_time: time_machine.Traveller,
    ) -> None:
        breaker, storage = create_breaker(), LateStorage(frozen_time, delay = 2)
        for _ in range(THRESHOLD):
            await breaker.record_request(storage)

        frozen_time.move_to(FROZEN_TIME + CIRCUIT_WINDOW - 1)
        await breaker.check(storage)

        assert breaker.open_for == CIRCUIT_RECOVERY

    @pytest.mark.asyncio
    async def test_circuit_closes_once_traffic_is_quiet(
        self,
        frozen_time: time_machine.Traveller,
    ) -> None:
        breaker, storage = create_breaker(), MemoryStorage()
        await send(breaker, storage, FLOOD)

        frozen_time.move_to(FROZEN_TIME + CIRCUIT_WINDOW + CIRCUIT_RECOVERY)

        assert await send(breaker, storage, 3) == 3
        assert breaker.is_open is False

    @pytest.mark.asyncio
    @pytest.mark.parametrize("recorded", [0, THRESHOLD])
    async def test_requests_do_not_wait_for_each_other(self, recorded: int) -> None:
        breaker, storage = create_breaker(), SlowStorage(parties = 5)
        for _ in range(recorded):
            await breaker.record_request(storage)

        async with asyncio.timeout(1):
            allowed = await asyncio.gather(*(breaker.check(storage) for _ in range(5)))

        assert allowed == [recorded < THRESHOLD] * 5
        assert breaker.current_state.failure_count == recorded // THRESHOLD


class TestOpenCircuit:
    """
    Tests for which clients an open circuit still lets through
    """
    @staticmethod
    async def is_admitted(mode: DefenseMode, credential: dict[str, str]) -> bool:
        """
        Send one request while the circuit is open
        """
        settings = RateLimiterSettings(
            LOG_VIOLATIONS = False,
            defense = DefenseSettings(MODE = mode),
            fingerprint = FingerprintSettings(JWT_SECRET = TEST_JWT_SECRET),
        )
        breaker, storage = create_breaker(), MemoryStorage()
        await send(breaker, storage, FLOOD)

        request = RequestFactory.create(headers = credential)
        fingerprinter = CompositeFingerprinter.from_settings(settings.fingerprint)
        try:
            await LayeredDefense(storage,
                                 settings,
                                 breaker).check_all_layers(
                                     request,
                                     await fingerprinter.extract(request),
                                     "GET:/items",
                                     [RuleFactory.per_minute()],
                                 )
        except EnhanceYourCalm:
            return False
        return True

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("credential",
         "admitted"),
        [
            ({},
             False),
            ({
                "X-API-Key": TEST_API_KEY
            },
             False),
            ({
                "Authorization": f"Bearer {signed_token(secret = 'x' * 32)}"
            },
             False),
            ({
                "Authorization": f"Bearer {signed_token()}"
            },
             True),
        ],
        ids = ["anonymous",
               "api key",
               "forged token",
               "signed token"],
    )
    async def test_adaptive_mode_lets_only_verified_users_through(
        self,
        credential: dict[str,
                         str],
        admitted: bool,
    ) -> None:
        assert await self.is_admitted(DefenseMode.ADAPTIVE, credential) is admitted

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("mode",
         "admitted"),
        [(DefenseMode.LOCKDOWN,
          False),
         (DefenseMode.DISABLED,
          True)],
    )
    async def test_other_modes_make_no_difference_between_clients(
        self,
        mode: DefenseMode,
        admitted: bool,
    ) -> None:
        token = {"Authorization": f"Bearer {signed_token()}"}

        assert await self.is_admitted(mode, {}) is admitted
        assert await self.is_admitted(mode, token) is admitted


class TestLayerOrder:
    """
    Tests for the budget all clients of an endpoint share
    """
    @staticmethod
    async def count_allowed(
        defense: LayeredDefense,
        client_ip: str,
        requests: int,
        limit: int = 10,
    ) -> int:
        """
        Count the requests of one address that pass every layer
        """
        allowed = 0
        for _ in range(requests):
            try:
                await defense.check_all_layers(
                    RequestFactory.create(),
                    FingerprintFactory.anonymous(ip = client_ip),
                    "GET:/items",
                    [RuleFactory.per_minute(limit)],
                )
            except EnhanceYourCalm:
                continue
            allowed += 1
        return allowed

    @staticmethod
    def create_defense(
        endpoint_limits: dict[str,
                              list[str]] | None = None,
        **settings: Any,
    ) -> LayeredDefense:
        """
        Create the layers with a cap of two clients per endpoint
        """
        defense = DefenseSettings(
            ENDPOINT_LIMIT_MULTIPLIER = 2,
            ENDPOINT_LIMITS = endpoint_limits or {},
        )
        return LayeredDefense(
            MemoryStorage(),
            RateLimiterSettings(LOG_VIOLATIONS = False,
                                defense = defense,
                                **settings),
        )

    @pytest.mark.asyncio
    async def test_blocked_client_does_not_lock_others_out(self) -> None:
        defense = self.create_defense()

        noisy = await self.count_allowed(defense, "198.51.100.1", FLOOD)
        quiet = await self.count_allowed(defense, "198.51.100.2", FLOOD)
        late = await self.count_allowed(defense, "198.51.100.3", FLOOD)

        assert (noisy, quiet, late) == (10, 10, 0)

    @pytest.mark.asyncio
    async def test_client_does_not_pay_for_what_the_endpoint_rejects(
        self,
        frozen_time: time_machine.Traveller,
    ) -> None:
        defense = self.create_defense(ALGORITHM = Algorithm.TOKEN_BUCKET)
        for client_ip in ("198.51.100.1", "198.51.100.2"):
            await self.count_allowed(defense, client_ip, 10)

        during = await self.count_allowed(defense, "198.51.100.3", 10)
        frozen_time.shift(30)
        after = await self.count_allowed(defense, "198.51.100.3", 20)

        assert (during, after) == (0, 10)

    @pytest.mark.asyncio
    async def test_cap_follows_the_limit_of_the_route(self) -> None:
        defense = self.create_defense(DEFAULT_LIMITS = ["10/minute"])

        allowed = await self.count_allowed(defense, "198.51.100.1", 60, limit = 50)

        assert allowed == 50

    @pytest.mark.asyncio
    async def test_cap_that_was_set_for_an_endpoint_is_not_multiplied(self) -> None:
        defense = self.create_defense({"GET:/items": ["13/minute"]})

        allowed = [
            await self.count_allowed(defense,
                                     f"198.51.100.{i}",
                                     FLOOD) for i in range(3)
        ]

        assert allowed == [10, 3, 0]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("serve",
         "path",
         "endpoint",
         "allowed"),
        [
            (lambda app: Mount("/v1", app = app),
             "/v1/items",
             "GET:/v1/items",
             3),
            (lambda app: Host("test", app = app),
             "/items",
             "GET://test/items",
             3),
            (
                lambda app: Mount("/v1", app = hide(Router([Mount("/shop", app)]))),
                "/v1/shop/items",
                "GET:/v1/shop/items",
                3,
            ),
            (
                lambda app: Mount("/v1", app = hide(Router([Mount("/{shop}", app)]))),
                "/v1/public/items",
                "GET:/v1/public/items",
                5,
            ),
        ],
        ids = [
            "mount",
            "host",
            "mount in a hidden app",
            "value that a client chooses there",
        ],
    )
    async def test_cap_is_found_by_the_whole_path_of_a_route(
        self,
        serve: Callable[[FastAPI],
                        Mount | Host],
        path: str,
        endpoint: str,
        allowed: int,
    ) -> None:
        settings = RateLimiterSettings(
            LOG_VIOLATIONS = False,
            defense = DefenseSettings(
                ENABLED = True,
                ENDPOINT_LIMITS = {endpoint: ["3/minute"]},
            ),
        )
        limiter = RateLimiter(settings, MemoryStorage())
        inner = FastAPI(
            dependencies = [Depends(RateLimitDep("5/minute",
                                                 limiter = limiter))]
        )

        @inner.get("/items")
        async def get_items() -> list[str]:
            return []

        app = Starlette(routes = [serve(inner)])
        statuses = await get_statuses(app, [path] * 10)

        assert statuses.count(200) == allowed

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("limits",
         "allowed"),
        [
            ({
                "GET:/items": ["3/minute"]
            },
             [3,
              0]),
            ({
                "GET:/items": ["3/minute"],
                "HEAD:/items": ["4/minute"]
            },
             [4,
              3]),
        ],
        ids = ["GET",
               "both"],
    )
    async def test_cap_for_get_covers_head_unless_there_is_one_for_head(
        self,
        limits: dict[str,
                     list[str]],
        allowed: list[int],
    ) -> None:
        settings = RateLimiterSettings(
            LOG_VIOLATIONS = False,
            defense = DefenseSettings(ENABLED = True,
                                      ENDPOINT_LIMITS = limits),
        )
        limiter = RateLimiter(settings, MemoryStorage())
        limit = Depends(RateLimitDep("5/minute", limiter = limiter))
        app = FastAPI(dependencies = [limit])
        app.add_api_route("/items", lambda: None, methods = ["GET", "HEAD"])

        served = []
        for method in ("HEAD", "GET"):
            statuses = []
            for i in range(10):
                client_ip = f"198.51.100.{i}"
                statuses += await get_statuses(app, ["/items"], method, client_ip)
            served.append(statuses.count(200))

        assert served == allowed

    @pytest.mark.asyncio
    async def test_cap_covers_a_method_in_small_letters(self) -> None:
        settings = RateLimiterSettings(
            LOG_VIOLATIONS = False,
            defense = DefenseSettings(
                ENABLED = True,
                ENDPOINT_LIMITS = {"POST:/flask/login": ["3/minute"]},
            ),
        )
        app = FastAPI()
        app.add_middleware(
            RateLimitMiddleware,
            limiter = RateLimiter(settings,
                                  MemoryStorage()),
            default_limit = "5/minute",
        )
        app.mount("/flask", PlainTextResponse("ok"))
        app = rewrite(app, method = "post")

        statuses = []
        for i in range(10):
            client_ip = f"198.51.100.{i}"
            statuses += await get_statuses(app, ["/flask/login"], client_ip = client_ip)

        assert statuses.count(200) == 3

    @pytest.mark.asyncio
    async def test_default_limits_apply_without_rules(self) -> None:
        settings = RateLimiterSettings(DEFAULT_LIMITS = ["2/minute"])
        defense = LayeredDefense(MemoryStorage(), settings)
        arguments = (RequestFactory.create(), FingerprintFactory.anonymous())

        for _ in range(2):
            await defense.check_all_layers(*arguments, "GET:/items", [])
        with pytest.raises(EnhanceYourCalm) as exc_info:
            await defense.check_all_layers(*arguments, "GET:/items", [])

        assert exc_info.value.result.limit == 2

    @pytest.mark.asyncio
    async def test_routes_that_share_a_limit_have_a_cap_each(self) -> None:
        settings = RateLimiterSettings(
            LOG_VIOLATIONS = False,
            defense = DefenseSettings(
                ENABLED = True,
                ENDPOINT_LIMIT_MULTIPLIER = 2,
                ENDPOINT_LIMITS = {"GET:/auth/login": ["6/minute"]},
            ),
        )
        scoped = ScopedRateLimiter(
            prefix = "/auth",
            default_rules = ["5/minute"],
            limiter = RateLimiter(settings,
                                  MemoryStorage()),
        )
        app = FastAPI(dependencies = [Depends(scoped)])

        async def endpoint() -> dict[str, bool]:
            return {"ok": True}

        allowed = {"/auth/login": 0, "/auth/logout": 0}
        for path in allowed:
            app.add_api_route(path, endpoint)
        for i in range(4):
            for path in allowed:
                statuses = await get_statuses(
                    app,
                    [path] * 5,
                    client_ip = f"198.51.100.{i}",
                )
                allowed[path] += statuses.count(200)

        assert allowed == {"/auth/login": 6, "/auth/logout": 10}

    @pytest.mark.asyncio
    async def test_equal_limits_of_one_route_use_the_cap_once(self) -> None:
        settings = RateLimiterSettings(
            LOG_VIOLATIONS = False,
            defense = DefenseSettings(ENABLED = True,
                                      ENDPOINT_LIMIT_MULTIPLIER = 2),
        )
        limiter = RateLimiter(settings, MemoryStorage())
        limits = [Depends(RateLimitDep("5/minute", limiter = limiter)) for _ in "ab"]
        app = FastAPI(dependencies = limits)

        @app.get("/items")
        async def get_items() -> list[str]:
            return []

        allowed = [
            (await get_statuses(app,
                                ["/items"] * 20,
                                client_ip = f"198.51.100.{i}")).count(200)
            for i in range(3)
        ]

        assert allowed == [5, 5, 0]

    @pytest.mark.asyncio
    async def test_an_equal_limit_on_the_route_does_not_share(self) -> None:
        storage = MemoryStorage()
        settings = RateLimiterSettings(LOG_VIOLATIONS = False)
        limiter = RateLimiter(settings, storage)
        request = RequestFactory.create(path = "/items", client_ip = "198.51.100.1")

        for _ in range(10):
            await limiter.check(request, "10/minute")
        allowed = await self.count_allowed(
            LayeredDefense(storage,
                           settings),
            "198.51.100.1",
            FLOOD,
        )

        assert allowed == 10

    @pytest.mark.asyncio
    async def test_rotating_a_header_does_not_open_another_budget(self) -> None:
        settings = RateLimiterSettings(LOG_VIOLATIONS = False)
        defense = LayeredDefense(MemoryStorage(), settings)

        allowed = 0
        for i in range(FLOOD):
            try:
                await defense.check_all_layers(
                    RequestFactory.create(),
                    FingerprintFactory.anonymous(user_agent = f"agent-{i}"),
                    "GET:/items",
                    [RuleFactory.per_minute(10)],
                )
            except EnhanceYourCalm:
                continue
            allowed += 1

        assert allowed == 10


class TestWithoutLimiter:
    """
    Tests for check_all_layers(), which works without a RateLimiter
    """
    @staticmethod
    async def check(defense: LayeredDefense) -> None:
        """
        Send one request of the same client past the layers
        """
        await defense.check_all_layers(
            RequestFactory.create(),
            FingerprintFactory.anonymous(),
            "GET:/items",
            [RuleFactory.per_minute(1)],
        )

    @pytest.mark.asyncio
    async def test_storage_failure_is_left_to_the_caller(
        self,
        redis_server: FakeServer,
    ) -> None:
        settings = RateLimiterSettings(FAIL_OPEN = True)
        defense = LayeredDefense(RedisStorage(url = FAKE_REDIS_URL), settings)

        redis_server.connected = False

        with pytest.raises(StorageError):
            await self.check(defense)

    @pytest.mark.asyncio
    async def test_rejection_follows_the_settings(self) -> None:
        settings = RateLimiterSettings(
            HTTP_420_MESSAGE = "Slow down",
            HTTP_420_DETAIL = "Come back later",
            INCLUDE_HEADERS = False,
        )
        defense = LayeredDefense(MemoryStorage(), settings)

        await self.check(defense)
        with pytest.raises(EnhanceYourCalm) as exc_info:
            await self.check(defense)

        assert exc_info.value.detail["message"] == "Slow down"
        assert exc_info.value.detail["detail"] == "Come back later"
        assert list(exc_info.value.headers) == ["Retry-After"]


class TestDefendedLimiter:
    """
    Tests for a limiter with RATELIMIT_DEFENSE_ENABLED

    Most tests send HTTP requests to an app whose routes are limited
    three times, by the middleware, a dependency and the decorator
    """
    PATHS = ("/a", "/b")

    @staticmethod
    def create_limiter(
        storage: Storage | None = None,
        prefix: str = "ratelimit",
        **defense: Any,
    ) -> RateLimiter:
        """
        Create a limiter whose circuit opens after a few requests
        """
        options = {
            "ENABLED": True,
            "MODE": DefenseMode.ADAPTIVE,
            "CIRCUIT_THRESHOLD": THRESHOLD,
            **defense,
        }
        return RateLimiter(
            RateLimiterSettings(
                LOG_VIOLATIONS = False,
                KEY_PREFIX = prefix,
                fingerprint = FingerprintSettings(JWT_SECRET = TEST_JWT_SECRET),
                defense = DefenseSettings(**options),
            ),
            storage or MemoryStorage(),
        )

    @classmethod
    def create_app(cls, limiter: RateLimiter, rule: str = "1000/minute") -> FastAPI:
        """
        Create an app that applies the rule three times per request
        """
        app = FastAPI()

        @limiter.limit(rule)
        async def endpoint(request: Request) -> dict[str, bool]:
            return {"ok": True}

        for path in cls.PATHS:
            app.add_api_route(
                path,
                endpoint,
                dependencies = [Depends(RateLimitDep(rule,
                                                     limiter = limiter))],
            )
        app.add_middleware(RateLimitMiddleware, limiter = limiter, default_limit = rule)
        return app

    @pytest.mark.asyncio
    async def test_nothing_changes_until_it_is_enabled(self) -> None:
        limiter = self.create_limiter(ENABLED = False)

        statuses = await get_statuses(self.create_app(limiter), self.PATHS * FLOOD)

        assert statuses == [200] * 2 * FLOOD

    @pytest.mark.asyncio
    async def test_request_counts_once_however_many_limits_it_meets(self) -> None:
        app = self.create_app(self.create_limiter())

        statuses = await get_statuses(app, self.PATHS * FLOOD)

        assert statuses.count(200) == THRESHOLD

    @pytest.mark.asyncio
    async def test_open_circuit_is_not_reported_as_the_clients_fault(self) -> None:
        app = self.create_app(self.create_limiter())
        await get_statuses(app, self.PATHS * FLOOD)

        [response] = await get_responses(app, ["/a"])

        assert response.status_code == HTTP_420_ENHANCE_YOUR_CALM
        assert "heavy load" in response.text

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("flood_at",
         "wait"),
        [(1,
          19),
         (18,
          5)],
        ids = ["the window ends last",
               "the recovery ends last"],
    )
    async def test_client_that_waits_for_the_circuit_is_served(
        self,
        frozen_time: time_machine.Traveller,
        flood_at: int,
        wait: int,
    ) -> None:
        limiter = self.create_limiter(CIRCUIT_WINDOW = 20, CIRCUIT_RECOVERY_TIME = 5)
        app = self.create_app(limiter)
        frozen_time.move_to(FROZEN_TIME + flood_at)
        await get_statuses(app, self.PATHS * FLOOD)

        [rejected] = await get_responses(app, ["/a"])
        frozen_time.shift(wait - 1)
        [too_early] = await get_responses(app, ["/a"])
        frozen_time.shift(1)
        [served] = await get_responses(app, ["/a"])

        assert rejected.headers["Retry-After"] == str(wait)
        assert too_early.headers["Retry-After"] == "1"
        assert served.status_code == 200

    @pytest.mark.asyncio
    async def test_log_names_the_layer_that_rejects(
        self,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        storage = MemoryStorage()
        limiter = RateLimiter(
            RateLimiterSettings(
                defense = DefenseSettings(
                    ENABLED = True,
                    ENDPOINT_LIMIT_MULTIPLIER = 2,
                    CIRCUIT_THRESHOLD = 5,
                )
            ),
            storage,
        )

        for client in (1, 1, 2, 3, 1, 4):
            await limiter.check(
                RequestFactory.create(client_ip = f"198.51.100.{client}"),
                "1/minute",
                raise_on_limit = False,
            )

        rejections = [
            record.layer
            for record in caplog.records
            if record.message == "Rate limit exceeded"
        ]
        assert rejections == ["user", "endpoint", "user", "global"]
        assert {key.split(":")[2] for key in storage._windows} == set(rejections)

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("mode",
         "admitted"),
        [(DefenseMode.ADAPTIVE,
          True),
         (DefenseMode.LOCKDOWN,
          False)],
    )
    async def test_open_circuit_and_signed_in_users(
        self,
        mode: DefenseMode,
        admitted: bool,
    ) -> None:
        app = self.create_app(self.create_limiter(MODE = mode))
        await get_statuses(app, self.PATHS * FLOOD)

        token = {"Authorization": f"Bearer {signed_token()}"}
        anonymous = await get_statuses(app, self.PATHS)
        signed_in = await get_statuses(app, self.PATHS, headers = token)

        assert anonymous.count(200) == 0
        assert signed_in.count(200) == (2 if admitted else 0)

    @pytest.mark.asyncio
    async def test_circuit_closes_again(
        self,
        frozen_time: time_machine.Traveller,
    ) -> None:
        app = self.create_app(self.create_limiter())
        await get_statuses(app, self.PATHS * FLOOD)

        frozen_time.shift(CIRCUIT_WINDOW + CIRCUIT_RECOVERY)

        assert await get_statuses(app, self.PATHS) == [200, 200]

    @pytest.mark.asyncio
    async def test_disabled_mode_keeps_the_cap_and_has_no_circuit(self) -> None:
        storage = MemoryStorage()
        limiter = self.create_limiter(
            storage,
            MODE = DefenseMode.DISABLED,
            ENDPOINT_LIMIT_MULTIPLIER = 2,
        )
        app = self.create_app(limiter, "50/minute")

        allowed = 0
        for i in range(3):
            statuses = await get_statuses(
                app,
                ["/a"] * 50,
                client_ip = f"198.51.100.{i}",
            )
            allowed += statuses.count(200)

        assert allowed == 100
        assert not [key for key in storage._windows if "circuit" in key]

    @pytest.mark.asyncio
    async def test_apps_with_their_own_prefix_have_their_own_circuit(self) -> None:
        storage = MemoryStorage()
        flooded = self.create_app(self.create_limiter(storage, "shop"))
        quiet = self.create_app(self.create_limiter(storage, "blog"))

        await get_statuses(flooded, self.PATHS * FLOOD)

        assert await get_statuses(quiet, self.PATHS) == [200, 200]

    @pytest.mark.asyncio
    @pytest.mark.usefixtures("redis_server")
    async def test_workers_on_one_redis_share_the_count(self) -> None:
        workers = [
            self.create_app(self.create_limiter(RedisStorage(url = FAKE_REDIS_URL)))
            for _ in range(2)
        ]

        statuses = []
        for i in range(FLOOD):
            statuses += await get_statuses(workers[i % 2], ["/a"])

        assert statuses.count(200) == THRESHOLD

    @pytest.mark.asyncio
    async def test_outage_does_not_switch_the_defense_off(
        self,
        redis_server: FakeServer,
    ) -> None:
        app = self.create_app(self.create_limiter(RedisStorage(url = FAKE_REDIS_URL)))

        redis_server.connected = False
        statuses = await get_statuses(app, self.PATHS * FLOOD)

        assert statuses.count(200) == THRESHOLD

    @pytest.mark.parametrize("enabled", [True, False])
    def test_mode_that_does_not_exist_is_rejected(self, enabled: bool) -> None:
        with pytest.raises(ValidationError, match = "'adaptive', 'lockdown'"):
            DefenseSettings(ENABLED = enabled, MODE = "challenge")
