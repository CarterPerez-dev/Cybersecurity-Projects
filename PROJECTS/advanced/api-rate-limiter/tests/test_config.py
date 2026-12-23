"""
ⒸAngelaMos | 2026
test_config.py

Tests that every setting is either applied or rejected

Tests:
  ENABLED - switches off limits, headers, delays and Redis
  DEFAULT_LIMIT - used wherever no limit is passed
  KEY_PREFIX, KEY_VERSION - keep apps on one storage apart
  Empty limits - rejected, because they would limit nothing
  Nested settings - read from the same place as the main ones
  ENVIRONMENT - refuses a production setup with no storage choice
  TRUSTED_PROXIES - only addresses and networks are accepted
  JWT_SECRET - not shown when it is invalid
  Misspelled arguments - rejected by every settings class
"""
from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import pytest
from fastapi import Depends, FastAPI
from pydantic import ValidationError

from fastapi_420.config import (
    DefenseSettings,
    FingerprintSettings,
    RateLimiterSettings,
    StorageSettings,
)
from fastapi_420.defense import LayeredDefense
from fastapi_420.dependencies import ScopedRateLimiter
from fastapi_420.limiter import RateLimiter
from fastapi_420.middleware import RateLimitMiddleware, SlowDownMiddleware
from fastapi_420.storage import MemoryStorage
from fastapi_420.types import FingerprintLevel

from tests.conftest import (
    FAKE_REDIS_URL,
    FingerprintFactory,
    RequestFactory,
    RuleFactory,
    get_statuses,
)


pytestmark = pytest.mark.usefixtures("frozen_time")

ATTEMPTS = 20
NUMERIC_SECRET = 8675309
VARIABLES = {
    "RATELIMIT_ALGORITHM": "token_bucket",
    "RATELIMIT_REDIS_URL": FAKE_REDIS_URL,
    "RATELIMIT_FP_LEVEL": "strict",
    "RATELIMIT_DEFENSE_MODE": "lockdown",
}


def create_app(limiter: RateLimiter, **options: Any) -> FastAPI:
    """
    Create an app with one route behind RateLimitMiddleware
    """
    app = FastAPI()

    @app.get("/items")
    async def items() -> list[str]:
        return []

    app.add_middleware(RateLimitMiddleware, limiter = limiter, **options)
    return app


class TestEnabled:
    """
    Tests for the RATELIMIT_ENABLED switch
    """
    @pytest.mark.asyncio
    async def test_disabled_limiter_allows_everything(self) -> None:
        limiter = RateLimiter(RateLimiterSettings(ENABLED = False), MemoryStorage())

        results = [
            await limiter.check(RequestFactory.create(),
                                "2/minute") for _ in range(ATTEMPTS)
        ]

        assert all(result.allowed for result in results)
        assert results[-1].headers == {}

    @pytest.mark.asyncio
    async def test_disabled_limiter_says_so_once(
        self,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        with caplog.at_level(logging.WARNING, logger = "fastapi_420"):
            limiter = RateLimiter(RateLimiterSettings(ENABLED = False))
            at_creation = list(caplog.messages)
            await limiter.init()
            await limiter.check(RequestFactory.create(), "2/minute")

        assert "disabled" in "".join(at_creation)
        assert caplog.messages == at_creation

    @pytest.mark.asyncio
    async def test_disabled_limiter_does_not_slow_requests_down(
        self,
        delays: list[float],
    ) -> None:
        limiter = RateLimiter(RateLimiterSettings(ENABLED = False), MemoryStorage())
        app = create_app(limiter)
        app.add_middleware(
            SlowDownMiddleware,
            limiter = limiter,
            threshold_limit = "1/minute",
        )

        statuses = await get_statuses(app, ["/items"] * ATTEMPTS)

        assert statuses == [200] * ATTEMPTS
        assert delays == []

    @pytest.mark.asyncio
    async def test_disabled_limiter_starts_without_its_storage(self) -> None:
        settings = RateLimiterSettings(
            ENABLED = False,
            FAIL_OPEN = False,
            storage = StorageSettings(
                REDIS_URL = "redis://127.0.0.1:1/0",
                FALLBACK_TO_MEMORY = False,
            ),
        )
        limiter = RateLimiter(settings)
        await limiter.init()

        result = await limiter.check(RequestFactory.create(), "1/minute")
        await limiter.close()

        assert result.allowed is True

    @pytest.mark.asyncio
    async def test_disabled_defense_allows_everything(self) -> None:
        defense = LayeredDefense(
            MemoryStorage(),
            RateLimiterSettings(ENABLED = False),
        )

        results = [
            await defense.check_all_layers(
                RequestFactory.create(),
                FingerprintFactory.anonymous(),
                "GET:/items",
                [RuleFactory.per_minute(1)],
            ) for _ in range(ATTEMPTS)
        ]

        assert all(result.allowed for result in results)


class TestDefaultLimit:
    """
    Tests for the RATELIMIT_DEFAULT_LIMIT setting
    """
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("options",
         "allowed"),
        [
            ({},
             3),
            ({
                "default_limit": "7/minute"
            },
             7),
        ],
        ids = ["setting",
               "argument"],
    )
    async def test_middleware_limit(
        self,
        options: dict[str,
                      str],
        allowed: int,
    ) -> None:
        settings = RateLimiterSettings(DEFAULT_LIMIT = "3/minute")
        app = create_app(RateLimiter(settings, MemoryStorage()), **options)

        statuses = await get_statuses(app, ["/items"] * ATTEMPTS)

        assert statuses.count(200) == allowed

    @pytest.mark.asyncio
    async def test_scoped_limiter_without_rules(self) -> None:
        settings = RateLimiterSettings(DEFAULT_LIMIT = "3/minute")
        scoped = ScopedRateLimiter(limiter = RateLimiter(settings, MemoryStorage()))
        app = FastAPI()

        @app.get("/items", dependencies = [Depends(scoped)])
        async def items() -> list[str]:
            return []

        statuses = await get_statuses(app, ["/items"] * ATTEMPTS)

        assert statuses.count(200) == 3


class TestKeyNames:
    """
    Tests for RATELIMIT_KEY_PREFIX and RATELIMIT_KEY_VERSION
    """
    @pytest.mark.asyncio
    @pytest.mark.parametrize("setting", ["KEY_PREFIX", "KEY_VERSION"])
    async def test_apps_with_other_key_names_do_not_share_a_storage(
        self,
        setting: str,
    ) -> None:
        storage = MemoryStorage()

        allowed = []
        for value in ("shop", "blog", "shop"):
            limiter = RateLimiter(RateLimiterSettings(**{setting: value}), storage)
            app = create_app(limiter, default_limit = "3/minute")
            statuses = await get_statuses(app, ["/items"] * ATTEMPTS)
            allowed.append(statuses.count(200))

        assert allowed == [3, 3, 0]


class TestEmptyLimits:
    """
    Tests that a limit cannot consist of no rules at all
    """
    @pytest.mark.parametrize(
        ("setting",
         "value"),
        [("DEFAULT_LIMITS",
          []),
         ("endpoint_limits",
          {
              "GET:/items": []
          })],
    )
    def test_empty_list_of_rules_is_rejected(self, setting: str, value: Any) -> None:
        with pytest.raises(ValidationError, match = setting):
            RateLimiterSettings(**{setting: value})


class TestNestedSettings:
    """
    Tests for where storage, fingerprint and defense settings come from
    """
    @staticmethod
    def read_variables(settings: RateLimiterSettings) -> dict[str, str]:
        """
        List one setting of each class under the name of its variable
        """
        return {
            "RATELIMIT_ALGORITHM": settings.ALGORITHM,
            "RATELIMIT_REDIS_URL": str(settings.storage.REDIS_URL),
            "RATELIMIT_FP_LEVEL": settings.fingerprint.LEVEL,
            "RATELIMIT_DEFENSE_MODE": settings.defense.MODE,
        }

    def test_variables_are_read_when_the_settings_are_created(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        for name, value in VARIABLES.items():
            monkeypatch.setenv(name, value)

        assert self.read_variables(RateLimiterSettings()) == VARIABLES

    def test_dotenv_file_is_read_for_all_of_them(self, tmp_path: Path) -> None:
        dotenv = tmp_path / "production.env"
        lines = [f"{name}={value}\n" for name, value in VARIABLES.items()]
        dotenv.write_text("".join(lines))

        settings = RateLimiterSettings(_env_file = dotenv)

        assert self.read_variables(settings) == VARIABLES

    def test_other_prefix_is_only_for_the_main_settings(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("APP_ENABLED", "true")
        monkeypatch.setenv("RATELIMIT_FP_LEVEL", "strict")

        settings = RateLimiterSettings(_env_prefix = "APP_")

        assert settings.defense.ENABLED is False
        assert settings.fingerprint.LEVEL == FingerprintLevel.STRICT

    def test_settings_that_were_passed_are_kept(self, tmp_path: Path) -> None:
        dotenv = tmp_path / "production.env"
        dotenv.write_text(f"RATELIMIT_REDIS_URL={FAKE_REDIS_URL}\n")

        settings = RateLimiterSettings(
            _env_file = dotenv,
            storage = StorageSettings(MEMORY_MAX_KEYS = 500),
        )

        assert settings.storage.MEMORY_MAX_KEYS == 500


class TestEnvironment:
    """
    Tests for the RATELIMIT_ENVIRONMENT setting
    """
    def test_production_needs_a_storage_choice(self) -> None:
        with pytest.raises(ValidationError, match = "Production requires"):
            RateLimiterSettings(
                ENVIRONMENT = "production",
                storage = StorageSettings(
                    REDIS_URL = None,
                    FALLBACK_TO_MEMORY = False,
                ),
            )

    def test_production_accepts_redis(self) -> None:
        settings = RateLimiterSettings(
            ENVIRONMENT = "production",
            storage = StorageSettings(
                REDIS_URL = FAKE_REDIS_URL,
                FALLBACK_TO_MEMORY = False,
            ),
        )

        assert settings.ENVIRONMENT == "production"


class TestTrustedProxies:
    """
    Tests for the RATELIMIT_FP_TRUSTED_PROXIES setting
    """
    @pytest.mark.parametrize(
        "entry",
        [
            "10.0.0.5",
            "10.0.0.0/8",
            "2001:db8::1",
            "2001:db8::/32",
            "::ffff:10.0.0.0/104"
        ],
    )
    def test_addresses_and_networks_are_accepted(self, entry: str) -> None:
        accepted = FingerprintSettings(TRUSTED_PROXIES = [entry]).TRUSTED_PROXIES

        assert accepted == [entry]

    @pytest.mark.parametrize("entry", ["proxy.internal", "10.0.0.5/8", ""])
    def test_other_entries_fail_at_startup(self, entry: str) -> None:
        with pytest.raises(ValidationError, match = "TRUSTED_PROXIES"):
            FingerprintSettings(TRUSTED_PROXIES = [entry])

    def test_environment_variable_holds_a_json_list(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("RATELIMIT_FP_TRUSTED_PROXIES", '["10.0.0.0/8"]')

        assert FingerprintSettings().TRUSTED_PROXIES == ["10.0.0.0/8"]


class TestTokenSecret:
    """
    Tests for the RATELIMIT_FP_JWT_SECRET setting
    """
    @pytest.mark.parametrize(
        ("settings_class",
         "options"),
        [
            (FingerprintSettings,
             {
                 "JWT_SECRET": NUMERIC_SECRET
             }),
            (RateLimiterSettings,
             {
                 "fingerprint": {
                     "JWT_SECRET": NUMERIC_SECRET
                 }
             }),
        ],
        ids = ["fingerprint settings",
               "dict"],
    )
    def test_invalid_secret_is_rejected_without_showing_it(
        self,
        settings_class: Any,
        options: dict[str,
                      Any],
    ) -> None:
        with pytest.raises(ValidationError, match = "JWT_SECRET") as exc_info:
            settings_class(**options)

        assert str(NUMERIC_SECRET) not in str(exc_info.value)


class TestMisspelledSettings:
    """
    Tests that a setting which does not exist is never ignored
    """
    @pytest.mark.parametrize(
        ("settings_class",
         "argument",
         "value"),
        [
            (RateLimiterSettings,
             "default_limit",
             "69/minute"),
            (StorageSettings,
             "redis_url",
             FAKE_REDIS_URL),
            (FingerprintSettings,
             "level",
             "strict"),
            (DefenseSettings,
             "mode",
             "lockdown"),
        ],
    )
    def test_unknown_argument_is_rejected(
        self,
        settings_class: Any,
        argument: str,
        value: str,
    ) -> None:
        with pytest.raises(TypeError, match = argument):
            settings_class(**{argument: value})

    def test_variables_of_other_settings_are_allowed_in_a_dotenv_file(
        self,
        tmp_path: Path,
    ) -> None:
        dotenv = tmp_path / ".env"
        dotenv.write_text(
            f"RATELIMIT_REDIS_URL={FAKE_REDIS_URL}\nRATELIMIT_DEFAULT_LIMIT=9/minute\n"
        )

        settings = RateLimiterSettings(_env_file = dotenv)

        assert settings.DEFAULT_LIMIT == "9/minute"
