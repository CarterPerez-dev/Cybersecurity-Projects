"""
ⒸAngelaMos | 2025
config.py

Pydantic-settings configuration with RATELIMIT_ env prefix

All rate limiter settings are validated here and loaded from
environment variables. The top-level RateLimiterSettings nests
three sub-configs (storage, fingerprint, defense). Validators reject
limits that cannot be parsed, a secret that cannot check the tokens
it is meant for, and a production setup with neither Redis nor the
memory fallback. The sub-configs are created together with it, so all
four read the same environment and files at the same moment.

A misspelled setting must not leave a limit at its default without a
word. An argument that does not exist is an error. A variable is only
logged, because other software can have variables with our prefix.

Key exports:
  StorageSettings - Redis URL, max keys, backend selection
  FingerprintSettings - extractor toggles and fingerprint level
  DefenseSettings - circuit breaker and endpoint caps, off by default
  RateLimiterSettings - main config that composes all sub-configs
  get_settings() - cached singleton factory

Connects to:
  options.py - checks the keys of ENDPOINT_LIMITS with require_endpoint()
  types.py - imports Algorithm, DefenseMode, FingerprintLevel, RateLimitRule
"""

from __future__ import annotations

import logging
from contextvars import ContextVar
from difflib import get_close_matches
from functools import lru_cache
from inspect import signature
from ipaddress import ip_network
from typing import TYPE_CHECKING, Annotated, Any, Literal

import jwt
from jwt.algorithms import get_default_algorithms, requires_cryptography
from pydantic import (
    Field,
    RedisDsn,
    SecretStr,
    field_validator,
    model_validator,
)
from pydantic_settings import (
    BaseSettings,
    EnvSettingsSource,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
)
from fastapi_420.options import require_endpoint
from fastapi_420.types import (
    Algorithm,
    DefenseMode,
    FingerprintLevel,
    RateLimitRule,
)

if TYPE_CHECKING:
    from collections.abc import Iterable


logger = logging.getLogger("fastapi_420")

PREFIX = "RATELIMIT_"
SIMILARITY = 0.8

SOURCE_OPTIONS = [
    name for name in signature(BaseSettings.__init__).parameters
    if name.startswith("_") and not name.startswith("__")
]
OPTIONS_OF_ONE_CLASS = ("_env_prefix", "_cli_", "_build_sources")

_shared_options: ContextVar[dict[str, Any]] = ContextVar("shared_options")


def _suggest(name: str, known: Iterable[str], prefix: str = "") -> str:
    """
    Ask for the setting that was probably meant, if one is similar

    A prefix that all of them have says nothing about that
    """
    settings = {setting.upper().removeprefix(prefix): setting for setting in known}
    unknown = name.upper().removeprefix(prefix)
    similar = get_close_matches(unknown, settings, 1, SIMILARITY)
    return f". Did you mean {settings[similar[0]]}?" if similar else ""


def _list_variables(settings: type[BaseSettings], prefix: str) -> set[str]:
    """
    List the variables that a settings class reads
    """
    return {f"{prefix}{name}".upper() for name in settings.model_fields}


class _Settings(BaseSettings):
    """
    Settings that reject an argument they do not have

    The subclasses read the same .env file, so extra = "forbid" would
    make each of them reject the variables that belong to the others.
    Settings that are created as a part of others read what those read.

    Errors do not show the input, because it can contain the password
    in REDIS_URL or JWT_SECRET, also when another setting is invalid
    """
    model_config = SettingsConfigDict(hide_input_in_errors = True)

    def __init__(self, **values: Any) -> None:
        settings = list(type(self).model_fields)
        known = [*settings, *SOURCE_OPTIONS]
        for name in values:
            if name not in known:
                hint = _suggest(name, known) or f". It has: {', '.join(settings)}"
                raise TypeError(
                    f"{type(self).__name__} has no setting named {name}{hint}"
                )
        super().__init__(**(_shared_options.get({}) | values))


class StorageSettings(_Settings):
    """
    Storage backend configuration

    REDIS_SOCKET_TIMEOUT also runs while the app blocks its event loop.
    With a short one, a slow synchronous call looks like an outage. A
    request waits as long for one of the REDIS_MAX_CONNECTIONS
    """
    model_config = SettingsConfigDict(
        env_prefix = PREFIX,
        env_file = ".env",
        env_file_encoding = "utf-8",
        extra = "ignore",
    )

    REDIS_URL: Annotated[RedisDsn | None, Field(repr = False)] = None
    REDIS_MAX_CONNECTIONS: Annotated[int, Field(ge = 1, le = 1000)] = 100
    REDIS_SOCKET_TIMEOUT: Annotated[float, Field(ge = 0.1, le = 60.0)] = 3.0
    REDIS_RETRY_ON_TIMEOUT: bool = False
    REDIS_RETRY_INTERVAL: Annotated[float, Field(ge = 0.1, le = 300.0)] = 5.0

    MEMORY_MAX_KEYS: Annotated[int, Field(ge = 100, le = 10_000_000)] = 100_000
    MEMORY_CLEANUP_INTERVAL: Annotated[int, Field(ge = 1, le = 3600)] = 60

    FALLBACK_TO_MEMORY: bool = True

    @property
    def unused(self) -> list[str]:
        """
        List the settings that have no effect without a REDIS_URL
        """
        if self.REDIS_URL:
            return []
        names = self.model_fields_set - {"REDIS_URL"}
        return sorted(name for name in names if name.startswith("REDIS_"))


class FingerprintSettings(_Settings):
    """
    Fingerprinting configuration

    X-Forwarded-For only counts if TRUST_X_FORWARDED_FOR is on. With an
    empty TRUSTED_PROXIES it then counts from anyone
    """
    model_config = SettingsConfigDict(
        env_prefix = f"{PREFIX}FP_",
        env_file = ".env",
        env_file_encoding = "utf-8",
        extra = "ignore",
    )

    LEVEL: FingerprintLevel = FingerprintLevel.NORMAL
    USE_IP: bool = True
    USE_USER_AGENT: bool = True
    USE_ACCEPT_HEADERS: bool = False
    USE_HEADER_ORDER: bool = False
    USE_AUTH: bool = True
    USE_TLS: bool = False
    USE_GEO: bool = False

    IPV6_PREFIX_LENGTH: Annotated[int, Field(ge = 32, le = 128)] = 64
    TRUSTED_PROXIES: list[str] = []
    TRUST_X_FORWARDED_FOR: bool = False

    IP_LIMIT_MULTIPLIER: Annotated[int, Field(ge = 1, le = 1000)] = 1
    JWT_SECRET: SecretStr | None = None
    JWT_ALGORITHMS: Annotated[list[str], Field(min_length = 1)] = ["HS256"]

    @field_validator("TRUSTED_PROXIES")
    @classmethod
    def validate_trusted_proxies(cls, entries: list[str]) -> list[str]:
        """
        Validate every entry is an address or a network
        """
        for entry in entries:
            ip_network(entry)
        return entries

    @field_validator("JWT_ALGORITHMS")
    @classmethod
    def validate_jwt_algorithms(cls, names: list[str]) -> list[str]:
        """
        Validate every algorithm is one that PyJWT can use
        """
        for name in names:
            try:
                jwt.get_algorithm_by_name(name)
            except NotImplementedError as error:
                if name in requires_cryptography:
                    raise ValueError(f"{name!r} needs pyjwt[crypto]") from error

                hint = _suggest(
                    name,
                    [*get_default_algorithms(),
                     *requires_cryptography],
                )
                raise ValueError(f"PyJWT has no algorithm {name!r}{hint}") from error
        return names

    @model_validator(mode = "after")
    def validate_jwt_secret(self) -> FingerprintSettings:
        """
        Validate the secret can check a token of every algorithm

        With a key that does not fit, no token would ever be valid. Every
        user would count as anonymous, and nothing would say why. PyJWT
        prepares some keys that it can only sign with, so an empty
        signature is checked as well, and is wrong for every usable key
        """
        if not self.JWT_SECRET:
            return self

        for name in self.JWT_ALGORITHMS:
            try:
                algorithm = jwt.get_algorithm_by_name(name)
                key = algorithm.prepare_key(self.JWT_SECRET.get_secret_value())
                algorithm.verify(b"", key, b"")
            except Exception:
                raise ValueError(
                    f"JWT_SECRET is not a key for {name}. HS256, HS384 and HS512 take "
                    "a secret text, the others the public key of a pair in PEM format"
                ) from None
        return self

    @property
    def unused(self) -> list[str]:
        """
        List the settings that have no effect without a JWT_SECRET
        """
        if self.JWT_SECRET:
            return []
        return sorted(self.model_fields_set & {"JWT_ALGORITHMS"})

    @property
    def unused_components(self) -> list[str]:
        """
        List the settings that have no effect without an IP_LIMIT_MULTIPLIER

        They tell the clients behind one address apart, and these share
        one budget until then. Without USE_IP an address has no budget,
        and nothing but these settings says who a client is
        """
        if self.IP_LIMIT_MULTIPLIER > 1 or not self.USE_IP:
            return []

        unused = set(self.overrides) - {"USE_IP", "USE_AUTH"}
        if self.LEVEL is not FingerprintLevel.NORMAL:
            unused.add("LEVEL")
        return sorted(unused)

    @property
    def overrides(self) -> dict[str, bool]:
        """
        Get the USE_* settings that were set and so replace the level's
        """
        return {
            name: getattr(self,
                          name)
            for name in self.model_fields_set
            if name.startswith("USE_")
        }


class DefenseSettings(_Settings):
    """
    DDoS defense layer configuration

    All clients of an endpoint together may use the limit of its route
    ENDPOINT_LIMIT_MULTIPLIER times. An endpoint in ENDPOINT_LIMITS has
    the limit from there instead, and that one is not multiplied
    """
    model_config = SettingsConfigDict(
        env_prefix = f"{PREFIX}DEFENSE_",
        env_file = ".env",
        env_file_encoding = "utf-8",
        extra = "ignore",
    )

    ENABLED: bool = False
    MODE: DefenseMode = DefenseMode.ADAPTIVE
    CIRCUIT_THRESHOLD: Annotated[int, Field(ge = 1)] = 10000
    CIRCUIT_WINDOW: Annotated[int, Field(ge = 1, le = 3600)] = 60
    CIRCUIT_RECOVERY_TIME: Annotated[int, Field(ge = 1, le = 3600)] = 30

    ENDPOINT_LIMIT_MULTIPLIER: Annotated[int, Field(ge = 1, le = 100)] = 10
    ENDPOINT_LIMITS: dict[str, Annotated[list[str], Field(min_length = 1)]] = {}

    @field_validator("ENDPOINT_LIMITS")
    @classmethod
    def validate_endpoint_limits(
        cls,
        limits: dict[str,
                     list[str]],
    ) -> dict[str,
              list[str]]:
        """
        Validate every endpoint can match and every limit can be parsed
        """
        for endpoint, rules in limits.items():
            require_endpoint("ENDPOINT_LIMITS", endpoint)
            for limit in rules:
                RateLimitRule.parse(limit)
        return limits

    @property
    def unused(self) -> list[str]:
        """
        List the settings that wait for ENABLED, if nobody has set it

        Whoever switches the defense off knows that they have no effect
        """
        if "ENABLED" in self.model_fields_set:
            return []
        return sorted(self.model_fields_set)

    def get_endpoint_rules(self, *keys: str) -> list[RateLimitRule]:
        """
        Parse and return the rules of the first key that is in ENDPOINT_LIMITS
        """
        limits = next(filter(None, map(self.ENDPOINT_LIMITS.get, keys)), [])
        return [RateLimitRule.parse(limit) for limit in limits]


NESTED_SETTINGS: list[type[_Settings]] = [
    StorageSettings,
    FingerprintSettings,
    DefenseSettings,
]


class RateLimiterSettings(_Settings):
    """
    Main rate limiter settings with environment variable support
    """
    model_config = SettingsConfigDict(
        env_prefix = PREFIX,
        env_file = ".env",
        env_file_encoding = "utf-8",
        extra = "ignore",
    )

    ENABLED: bool = True
    ALGORITHM: Algorithm = Algorithm.SLIDING_WINDOW
    DEFAULT_LIMIT: str = "100/minute"
    DEFAULT_LIMITS: Annotated[list[str],
                              Field(min_length = 1)] = ["100/minute",
                                                        "1000/hour"]
    FAIL_OPEN: bool = True
    KEY_PREFIX: Annotated[str, Field(min_length = 1)] = "ratelimit"
    KEY_VERSION: str = "v1"
    INCLUDE_HEADERS: bool = True
    LOG_VIOLATIONS: bool = True
    ENVIRONMENT: Literal["development", "staging", "production"] = "development"

    HTTP_420_MESSAGE: str = "Enhance your calm"
    HTTP_420_DETAIL: str = "Rate limit exceeded. Take a breather."

    storage: StorageSettings = Field(default_factory = StorageSettings)
    fingerprint: FingerprintSettings = Field(default_factory = FingerprintSettings)
    defense: DefenseSettings = Field(default_factory = DefenseSettings)

    def __init__(self, **values: Any) -> None:
        """
        Let the nested settings read the same files as this class

        Pydantic does not pass its options on, neither an argument like
        _env_file nor what a subclass has in its model_config. One like
        _env_prefix must not be, because each class has a prefix of its own
        """
        defaults = RateLimiterSettings.model_config
        config = {
            f"_{name}": value
            for name, value in type(self).model_config.items()
            if value != defaults.get(name)
        }
        options = {
            name: value
            for name, value in (config | values).items()
            if name in SOURCE_OPTIONS and not name.startswith(OPTIONS_OF_ONE_CLASS)
        }
        with _shared_options.set(options):
            super().__init__(**values)

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource,
               ...]:
        """
        Read the usual sources, and log the variables no setting has

        With a delimiter for nested settings, a variable can begin with
        the name of a group and go on with the one of a setting in it
        """
        settings: set[str] = set()
        for nested in NESTED_SETTINGS:
            settings |= _list_variables(nested, nested.model_config["env_prefix"])

        variables: set[str] = set()
        groups: tuple[str, ...] = ()
        for source in (env_settings, dotenv_settings):
            if isinstance(source, EnvSettingsSource):
                own = _list_variables(cls, source.env_prefix)
                settings |= own
                variables.update(map(str.upper, source.env_vars))
                if delimiter := source.env_nested_delimiter:
                    groups = tuple(f"{name}{delimiter}".upper() for name in own)

        for variable in sorted(variables - settings):
            if variable.startswith(PREFIX) and not variable.startswith(groups):
                hint = _suggest(variable, settings, PREFIX)
                logger.warning(
                    "%s has no effect, because there is no such setting%s",
                    variable,
                    hint,
                )

        return super().settings_customise_sources(
            settings_cls,
            init_settings,
            env_settings,
            dotenv_settings,
            file_secret_settings,
        )

    @field_validator("DEFAULT_LIMIT", "DEFAULT_LIMITS")
    @classmethod
    def validate_limits(cls, limits: str | list[str]) -> str | list[str]:
        """
        Validate all limit strings can be parsed
        """
        for limit in [limits] if isinstance(limits, str) else limits:
            RateLimitRule.parse(limit)
        return limits

    @model_validator(mode = "after")
    def validate_production_settings(self) -> RateLimiterSettings:
        """
        Enforce stricter settings in production
        """
        if self.ENVIRONMENT == "production":  # noqa: SIM102
            if self.storage.REDIS_URL is None and not self.storage.FALLBACK_TO_MEMORY:
                raise ValueError(
                    "Production requires Redis URL or FALLBACK_TO_MEMORY=True"
                )
        return self

    @property
    def has_own_prefix(self) -> bool:
        """
        Check if somebody chose the KEY_PREFIX, which is the same for every
        app otherwise
        """
        shared = RateLimiterSettings.model_fields["KEY_PREFIX"].default
        return "KEY_PREFIX" in self.model_fields_set or shared != self.KEY_PREFIX

    def get_default_rules(self) -> list[RateLimitRule]:
        """
        Parse and return default rate limit rules
        """
        return [RateLimitRule.parse(limit) for limit in self.DEFAULT_LIMITS]


@lru_cache
def get_settings() -> RateLimiterSettings:
    """
    Cached settings instance
    """
    return RateLimiterSettings()
