"""
ⒸAngelaMos | 2026
test_config.py

Tests that settings are either applied or rejected

Tests:
  ENABLED - switches off limits, headers, delays and Redis
  DEFAULT_LIMIT - what RateLimitMiddleware and ScopedRateLimiter use
    if no limit is passed
  KEY_PREFIX, KEY_VERSION - keep apps on one storage apart, so the
    prefix cannot be empty
  Empty limits - rejected, because a limit needs at least one rule
  ENDPOINT_LIMITS - only endpoints that a request can match
  Nested settings - read from the same place as the main ones, also
    with the options of pydantic
  ENVIRONMENT - refuses a production setup with no storage choice
  TRUSTED_PROXIES - only addresses and networks are accepted
  JWT_SECRET, JWT_ALGORITHMS - have to fit each other, and the secret
    is not shown when it is invalid
  Misspelled settings - an argument is rejected by every class, and a
    variable is logged, with the name that was probably meant
"""
from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from fastapi import Depends, FastAPI
from pydantic import ValidationError
from pydantic_settings import SettingsConfigDict, SettingsError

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
    TEST_JWT_SECRET,
    FingerprintFactory,
    RequestFactory,
    RuleFactory,
    get_statuses,
)


pytestmark = pytest.mark.usefixtures("frozen_time")

ATTEMPTS = 20
NUMERIC_SECRET = 8675309
PUBLIC_KEY = """-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEu4Vhbeyxx3T/xOqfgSy1Q8ag9rf0
rBaNB62A/oimpD60tHdfDSgr+fSjIMR4v4ecVtJs/YJTJW1hv20Fupl4Iw==
-----END PUBLIC KEY-----"""
SETTINGS = [
    RateLimiterSettings,
    StorageSettings,
    FingerprintSettings,
    DefenseSettings,
]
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
    @staticmethod
    async def count_allowed(*apps: dict[str, str]) -> list[int]:
        """
        Use up 3/minute in one app after the other, all on one storage
        """
        storage = MemoryStorage()

        allowed = []
        for settings in apps:
            limiter = RateLimiter(RateLimiterSettings(**settings), storage)
            app = create_app(limiter, default_limit = "3/minute")
            statuses = await get_statuses(app, ["/items"] * ATTEMPTS)
            allowed.append(statuses.count(200))
        return allowed

    @pytest.mark.asyncio
    @pytest.mark.parametrize("setting", ["KEY_PREFIX", "KEY_VERSION"])
    async def test_apps_with_other_key_names_do_not_share_a_storage(
        self,
        setting: str,
    ) -> None:
        apps = [{setting: value} for value in ("shop", "blog", "shop")]

        assert await self.count_allowed(*apps) == [3, 3, 0]

    @pytest.mark.asyncio
    async def test_apps_without_a_name_share_the_limits_of_equal_routes(self) -> None:
        assert await self.count_allowed({}, {}) == [3, 0]

    def test_empty_variable_is_not_a_name(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("RATELIMIT_KEY_PREFIX", "")

        with pytest.raises(ValidationError, match = "KEY_PREFIX"):
            RateLimiterSettings()


class TestEmptyLimits:
    """
    Tests that a limit cannot consist of no rules at all
    """
    @pytest.mark.parametrize(
        ("settings_class",
         "setting",
         "value"),
        [
            (RateLimiterSettings,
             "DEFAULT_LIMITS",
             []),
            (DefenseSettings,
             "ENDPOINT_LIMITS",
             {
                 "GET:/items": []
             }),
        ],
    )
    def test_empty_list_of_rules_is_rejected(
        self,
        settings_class: Any,
        setting: str,
        value: Any,
    ) -> None:
        with pytest.raises(ValidationError, match = setting):
            settings_class(**{setting: value})


class TestEndpointLimits:
    """
    Tests for the RATELIMIT_DEFENSE_ENDPOINT_LIMITS setting
    """
    @pytest.mark.parametrize(
        "key",
        [
            "get:/items",
            "GET /items",
            "/items",
            "GET:items",
            "GET,POST:/items",
            "*:/items",
            "GET:/items/*",
        ],
    )
    def test_endpoint_that_no_request_can_match_is_rejected(self, key: str) -> None:
        with pytest.raises(ValidationError, match = "METHOD:/path") as exc_info:
            DefenseSettings(ENDPOINT_LIMITS = {key: ["3/minute"]})

        assert f"ENDPOINT_LIMITS[{key!r}]" in str(exc_info.value)

    def test_method_that_http_does_not_have_is_logged(
        self,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        defense = DefenseSettings(ENDPOINT_LIMITS = {"PSOT:/items": ["3/minute"]})

        assert defense.get_endpoint_rules("PSOT:/items") == [RuleFactory.per_minute(3)]
        [message] = caplog.messages
        assert message.startswith("ENDPOINT_LIMITS has 'PSOT:/items'")

    def test_environment_variable_holds_a_json_object(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        limits = {"GET:/items/{item_id}": ["200/minute", "5000/hour"]}
        monkeypatch.setenv("RATELIMIT_DEFENSE_ENDPOINT_LIMITS", json.dumps(limits))

        defense = RateLimiterSettings().defense

        assert defense.get_endpoint_rules("GET:/items/{item_id}") == [
            RuleFactory.per_minute(200),
            RuleFactory.per_hour(5000),
        ]
        assert defense.get_endpoint_rules("GET:/orders") == []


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

    def test_other_options_are_for_all_of_them(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("RATELIMIT_KEY_PREFIX", "")
        monkeypatch.setenv("RATELIMIT_REDIS_URL", "")

        settings = RateLimiterSettings(_env_ignore_empty = True)

        assert settings.KEY_PREFIX == "ratelimit"
        assert settings.storage.REDIS_URL is None

    def test_sources_of_a_subclass_are_for_all_of_them(self, tmp_path: Path) -> None:
        dotenv = tmp_path / "shop.env"
        lines = [f"{name}={value}\n" for name, value in VARIABLES.items()]
        dotenv.write_text("".join(lines))

        class ShopSettings(RateLimiterSettings):
            """
            Settings of an app that has a file of its own
            """
            model_config = SettingsConfigDict(env_file = dotenv)

        assert self.read_variables(ShopSettings()) == VARIABLES

    @pytest.mark.parametrize("in_subclass", [False, True], ids = ["option", "subclass"])
    def test_variables_can_name_a_group_and_a_setting_in_it(
        self,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
        in_subclass: bool,
    ) -> None:
        class NestedSettings(RateLimiterSettings):
            """
            Settings that are read from variables with two underscores
            """
            model_config = SettingsConfigDict(env_nested_delimiter = "__")

        monkeypatch.setenv("RATELIMIT_FP_LEVEL", "strict")
        monkeypatch.setenv("RATELIMIT_DEFENSE__ENABLED", "true")
        monkeypatch.setenv("RATELIMIT_STORAGE__REDIS_MAX_CONNECTIONS", "7")

        if in_subclass:
            settings: RateLimiterSettings = NestedSettings()
        else:
            settings = RateLimiterSettings(_env_nested_delimiter = "__")

        assert settings.defense.ENABLED is True
        assert settings.storage.REDIS_MAX_CONNECTIONS == 7
        assert settings.fingerprint.LEVEL == FingerprintLevel.STRICT
        assert caplog.messages == []

    @pytest.mark.parametrize("in_file", [False, True], ids = ["environment", "file"])
    def test_variable_for_a_whole_group_works_together_with_an_option(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        in_file: bool,
    ) -> None:
        group = '{"REDIS_MAX_CONNECTIONS": 7}'
        dotenv = tmp_path / "production.env"
        dotenv.write_text(f"RATELIMIT_REDIS_URL={FAKE_REDIS_URL}\n")
        if in_file:
            dotenv.write_text(f"{dotenv.read_text()}RATELIMIT_STORAGE={group}\n")
        else:
            monkeypatch.setenv("RATELIMIT_STORAGE", group)

        storage = RateLimiterSettings(_env_file = dotenv).storage

        assert storage.REDIS_MAX_CONNECTIONS == 7
        assert str(storage.REDIS_URL) == FAKE_REDIS_URL

    def test_options_do_not_outlive_the_settings_they_were_for(
        self,
        tmp_path: Path,
    ) -> None:
        dotenv = tmp_path / "production.env"
        dotenv.write_text(f"RATELIMIT_REDIS_URL={FAKE_REDIS_URL}\n")

        RateLimiterSettings(_env_file = dotenv)
        with pytest.raises(ValidationError):
            RateLimiterSettings(_env_file = dotenv, DEFAULT_LIMIT = "five/minute")

        assert StorageSettings().REDIS_URL is None
        assert RateLimiterSettings().storage.REDIS_URL is None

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

    @pytest.mark.parametrize(
        ("secret",
         "algorithms",
         "unfit"),
        [
            (TEST_JWT_SECRET,
             ["RS256"],
             "RS256"),
            (TEST_JWT_SECRET,
             ["HS256",
              "ES256"],
             "ES256"),
            (TEST_JWT_SECRET,
             ["none"],
             "none"),
            (PUBLIC_KEY,
             ["HS256"],
             "HS256"),
            (PUBLIC_KEY.replace("\n",
                                r"\n"),
             ["ES256"],
             "ES256"),
        ],
        ids = [
            "text for RS256",
            "text for one of two",
            "text for no signature",
            "public key for HS256",
            "public key without its line breaks",
        ],
    )
    def test_secret_that_cannot_check_a_token_is_rejected(
        self,
        secret: str,
        algorithms: list[str],
        unfit: str,
    ) -> None:
        with pytest.raises(ValidationError) as exc_info:
            FingerprintSettings(JWT_SECRET = secret, JWT_ALGORITHMS = algorithms)

        assert f"JWT_SECRET is not a key for {unfit}" in str(exc_info.value)
        assert secret not in str(exc_info.value)

    @pytest.mark.parametrize(
        ("secret",
         "algorithms"),
        [
            (TEST_JWT_SECRET,
             ["HS256",
              "HS512"]),
            (PUBLIC_KEY,
             ["ES256"]),
            ("",
             ["ES256"]),
            (None,
             ["ES256"]),
        ],
        ids = ["shared secret",
               "public key",
               "empty",
               "none"],
    )
    def test_secret_that_fits_or_is_not_set_is_accepted(
        self,
        secret: str | None,
        algorithms: list[str],
    ) -> None:
        assert FingerprintSettings(JWT_SECRET = secret, JWT_ALGORITHMS = algorithms)

    @pytest.mark.parametrize("algorithm", ["RS256", "PS512"])
    def test_public_key_of_a_pair_is_accepted_and_a_private_one_for_rsa_is_not(
        self,
        algorithm: str,
    ) -> None:
        pair = rsa.generate_private_key(public_exponent = 65537, key_size = 2048)
        private_key = pair.private_bytes(
            Encoding.PEM,
            PrivateFormat.PKCS8,
            NoEncryption(),
        ).decode()
        public_key = pair.public_key().public_bytes(
            Encoding.PEM,
            PublicFormat.SubjectPublicKeyInfo,
        ).decode()

        names = [algorithm]
        assert FingerprintSettings(JWT_SECRET = public_key, JWT_ALGORITHMS = names)
        with pytest.raises(ValidationError, match = "public key of a pair") as exc_info:
            FingerprintSettings(JWT_SECRET = private_key, JWT_ALGORITHMS = names)

        assert f"JWT_SECRET is not a key for {algorithm}" in str(exc_info.value)
        assert private_key not in str(exc_info.value)


class TestTokenAlgorithms:
    """
    Tests for the RATELIMIT_FP_JWT_ALGORITHMS setting
    """
    @pytest.mark.parametrize(
        ("name",
         "hint"),
        [
            ("hs256",
             ". Did you mean HS256?"),
            ("HS2566",
             ". Did you mean HS256?"),
            ("ES255",
             ". Did you mean ES256?"),
            ("SHA3",
             ""),
            ("",
             ""),
        ],
    )
    def test_name_that_does_not_exist_is_rejected(self, name: str, hint: str) -> None:
        with pytest.raises(ValidationError, match = "JWT_ALGORITHMS") as exc_info:
            FingerprintSettings(JWT_ALGORITHMS = ["HS256", name])

        assert f"PyJWT has no algorithm {name!r}{hint} [" in str(exc_info.value)

    def test_algorithm_that_needs_another_package_is_rejected_without_it(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        installed = jwt.get_algorithm_by_name

        def find(name: str) -> Any:
            """
            Find what PyJWT has without the cryptography package
            """
            if name not in ("HS256", "HS384", "HS512"):
                raise NotImplementedError
            return installed(name)

        monkeypatch.setattr(jwt, "get_algorithm_by_name", find)

        with pytest.raises(ValidationError, match = r"'RS256' needs pyjwt\[crypto\]"):
            FingerprintSettings(JWT_ALGORITHMS = ["RS256"])

    def test_empty_list_is_rejected(self) -> None:
        with pytest.raises(ValidationError, match = "JWT_ALGORITHMS"):
            FingerprintSettings(JWT_ALGORITHMS = [])


class TestMisspelledSettings:
    """
    Tests for settings that a class does not have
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

    @pytest.mark.parametrize("settings_class", SETTINGS)
    def test_unknown_option_of_pydantic_is_rejected(self, settings_class: Any) -> None:
        with pytest.raises(TypeError, match = "Did you mean _env_file"):
            settings_class(_env_fiel = "production.env")

    @pytest.mark.parametrize(
        ("argument",
         "hint"),
        [
            ("default_limit",
             "Did you mean DEFAULT_LIMIT?"),
            ("ALGORITM",
             "Did you mean ALGORITHM?"),
            ("SPEED",
             "It has: ENABLED, ALGORITHM, "),
        ],
    )
    def test_error_helps_to_find_the_right_name(self, argument: str, hint: str) -> None:
        with pytest.raises(TypeError) as exc_info:
            RateLimiterSettings(**{argument: 1})

        assert hint in str(exc_info.value)

    @pytest.mark.parametrize("in_file", [False, True], ids = ["environment", "file"])
    @pytest.mark.parametrize(
        ("variable",
         "hint"),
        [
            ("RATELIMIT_DEFAULT_LIMT",
             "Did you mean RATELIMIT_DEFAULT_LIMIT?"),
            ("RATELIMIT_TRUSTED_PROXIES",
             "Did you mean RATELIMIT_FP_TRUSTED_PROXIES?"),
            ("RATELIMIT_DEFENCE_ENABLED",
             "Did you mean RATELIMIT_DEFENSE_ENABLED?"),
            ("ratelimit_enable",
             "Did you mean RATELIMIT_ENABLED?"),
            ("RATELIMIT_STORAGE_URL",
             "there is no such setting"),
        ],
    )
    def test_unknown_variable_is_logged_without_its_value(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        caplog: pytest.LogCaptureFixture,
        variable: str,
        hint: str,
        in_file: bool,
    ) -> None:
        dotenv = tmp_path / ".env"
        if in_file:
            dotenv.write_text(f"{variable}={NUMERIC_SECRET}\n")
        else:
            monkeypatch.setenv(variable, str(NUMERIC_SECRET))

        RateLimiterSettings(_env_file = dotenv)

        [message] = caplog.messages
        assert message.startswith(f"{variable.upper()} has no effect")
        assert message.endswith(hint)
        assert str(NUMERIC_SECRET) not in message

    def test_variable_with_the_usual_prefix_is_logged_if_another_one_was_set(
        self,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        monkeypatch.setenv("RATELIMIT_DEFAULT_LIMIT", "1/minute")
        monkeypatch.setenv("SHOP_DEFAULT_LIMIT", "9/minute")

        settings = RateLimiterSettings(_env_prefix = "SHOP_")

        assert settings.DEFAULT_LIMIT == "9/minute"
        [message] = caplog.messages
        assert message.startswith("RATELIMIT_DEFAULT_LIMIT has no effect")
        assert message.endswith("Did you mean SHOP_DEFAULT_LIMIT?")

    def test_variables_that_exist_are_not_logged(
        self,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        for settings_class in SETTINGS:
            for name in settings_class.model_fields:
                prefix = settings_class.model_config["env_prefix"]
                monkeypatch.setenv(f"{prefix}{name}", "not a valid value")

        with pytest.raises(SettingsError):
            RateLimiterSettings()

        assert caplog.messages == []

    def test_variables_of_others_are_not_logged(
        self,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        class ShopSettings(RateLimiterSettings):
            """
            Settings of an app that adds one of its own
            """
            SHOP_NAME: str = ""

        monkeypatch.setenv("DEFAULT_LIMIT", "1/minute")
        monkeypatch.setenv("RATELIMIT_SHOP_NAME", "corner shop")

        assert ShopSettings().SHOP_NAME == "corner shop"
        assert caplog.messages == []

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
