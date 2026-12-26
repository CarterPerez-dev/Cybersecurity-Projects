"""
ⒸAngelaMos | 2025
config.py

Pydantic-settings configuration with RATELIMIT_ env prefix

All rate limiter settings are validated here and loaded from
environment variables. The top-level RateLimiterSettings nests
three sub-configs (storage, fingerprint, defense) and includes
model validators that resolve shorthand like algorithm names
and rule strings into their typed equivalents. The sub-configs
are created together with it, so all four read the environment
at the same moment.

Key exports:
  StorageSettings - Redis URL, max keys, backend selection
  FingerprintSettings - extractor toggles and fingerprint level
  DefenseSettings - circuit breaker and endpoint caps, off by default
  RateLimiterSettings - main config that composes all sub-configs
  get_settings() - cached singleton factory

Connects to:
  types.py - imports Algorithm, DefenseMode, FingerprintLevel, RateLimitRule
"""

from __future__ import annotations

from functools import lru_cache
from ipaddress import ip_network
from typing import Annotated, Any, Literal

from pydantic import (
    Field,
    RedisDsn,
    SecretStr,
    field_validator,
    model_validator,
)
from pydantic_settings import (
    BaseSettings,
    SettingsConfigDict,
)
from fastapi_420.types import (
    Algorithm,
    DefenseMode,
    FingerprintLevel,
    RateLimitRule,
)


FILE_OPTIONS = ("_env_file", "_env_file_encoding", "_secrets_dir")


class _Settings(BaseSettings):
    """
    Settings that reject an argument they do not have

    The subclasses read the same .env file, so extra = "forbid" would
    make each of them reject the variables that belong to the others.

    Errors do not show the input, because it can contain the password
    in REDIS_URL or JWT_SECRET, also when another setting is invalid.
    """
    model_config = SettingsConfigDict(hide_input_in_errors = True)

    def __init__(self, **values: Any) -> None:
        known = list(type(self).model_fields)
        unknown = [
            name for name in values if name not in known and not name.startswith("_")
        ]
        if unknown:
            raise TypeError(
                f"{type(self).__name__} has no setting named "
                f"{', '.join(unknown)}. It has: {', '.join(known)}"
            )
        super().__init__(**values)


class StorageSettings(_Settings):
    """
    Storage backend configuration

    REDIS_SOCKET_TIMEOUT also runs while the app blocks its event loop.
    With a short one, a slow synchronous call looks like an outage.
    """
    model_config = SettingsConfigDict(
        env_prefix = "RATELIMIT_",
        env_file = ".env",
        env_file_encoding = "utf-8",
        extra = "ignore",
    )

    REDIS_URL: Annotated[RedisDsn | None, Field(repr = False)] = None
    REDIS_MAX_CONNECTIONS: Annotated[int, Field(ge = 1, le = 1000)] = 100
    REDIS_SOCKET_TIMEOUT: Annotated[float, Field(ge = 0.1, le = 60.0)] = 3.0
    REDIS_RETRY_ON_TIMEOUT: bool = False
    REDIS_RETRY_INTERVAL: Annotated[float, Field(ge = 0.1, le = 300.0)] = 5.0
    REDIS_DECODE_RESPONSES: bool = True

    MEMORY_MAX_KEYS: Annotated[int, Field(ge = 100, le = 10_000_000)] = 100_000
    MEMORY_CLEANUP_INTERVAL: Annotated[int, Field(ge = 1, le = 3600)] = 60

    FALLBACK_TO_MEMORY: bool = True


class FingerprintSettings(_Settings):
    """
    Fingerprinting configuration
    """
    model_config = SettingsConfigDict(
        env_prefix = "RATELIMIT_FP_",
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
    JWT_ALGORITHMS: list[str] = ["HS256"]

    @field_validator("TRUSTED_PROXIES")
    @classmethod
    def validate_trusted_proxies(cls, entries: list[str]) -> list[str]:
        """
        Validate every entry is an address or a network
        """
        for entry in entries:
            ip_network(entry)
        return entries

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
    """
    model_config = SettingsConfigDict(
        env_prefix = "RATELIMIT_DEFENSE_",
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
    LOCKDOWN_ALLOW_AUTHENTICATED: bool = True
    LOCKDOWN_ALLOW_KNOWN_GOOD: bool = True

    @model_validator(mode = "after")
    def validate_mode(self) -> DefenseSettings:
        """
        Validate the mode is one that exists
        """
        if self.ENABLED and self.MODE == DefenseMode.CHALLENGE:
            raise ValueError("Defense mode challenge is not implemented")
        return self


class RateLimiterSettings(_Settings):
    """
    Main rate limiter settings with environment variable support
    """
    model_config = SettingsConfigDict(
        env_prefix = "RATELIMIT_",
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
    KEY_PREFIX: str = "ratelimit"
    KEY_VERSION: str = "v1"
    INCLUDE_HEADERS: bool = True
    LOG_VIOLATIONS: bool = True
    ENVIRONMENT: Literal["development", "staging", "production"] = "development"

    HTTP_420_MESSAGE: str = "Enhance your calm"
    HTTP_420_DETAIL: str = "Rate limit exceeded. Take a breather."

    endpoint_limits: dict[str,
                          Annotated[list[RateLimitRule],
                                    Field(min_length = 1)]] = {}

    storage: StorageSettings = Field(default_factory = StorageSettings)
    fingerprint: FingerprintSettings = Field(default_factory = FingerprintSettings)
    defense: DefenseSettings = Field(default_factory = DefenseSettings)

    def __init__(self, **values: Any) -> None:
        """
        Let the nested settings read the same files as this class

        Pydantic does not pass its options on. One like _env_prefix must
        not be, because each class has a prefix of its own.
        """
        files = {name: values[name] for name in FILE_OPTIONS if name in values}
        nested = {
            "storage": StorageSettings,
            "fingerprint": FingerprintSettings,
            "defense": DefenseSettings,
        }
        for name, settings in nested.items():
            if files and name not in values:
                values[name] = settings(**files)
        super().__init__(**values)

    @model_validator(mode = "after")
    def validate_limits(self) -> RateLimiterSettings:
        """
        Validate all limit strings can be parsed
        """
        RateLimitRule.parse(self.DEFAULT_LIMIT)
        for limit in self.DEFAULT_LIMITS:
            RateLimitRule.parse(limit)
        return self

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
