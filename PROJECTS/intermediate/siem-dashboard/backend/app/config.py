"""
©AngelaMos | 2026
config.py

Pydantic Settings configuration for the SIEM backend

All runtime configuration is loaded from environment variables or
a .env file. Covers MongoDB, Redis, JWT, CORS, rate limiting, Redis
Streams, scenario playback, and dashboard aggregation settings.
The module-level settings singleton is imported across the entire app.

Key exports:
  Settings - pydantic-settings class with all config fields
  settings - singleton instance used by other modules
"""

from pathlib import Path
from typing import Self
from urllib.parse import urlsplit

from pydantic import field_validator, model_validator
from pydantic_settings import (
    BaseSettings,
    SettingsConfigDict,
)


INSECURE_SECRET_KEY = "change-me-in-production"
SECRET_KEY_MIN_LENGTH = 32


class Settings(BaseSettings):
    """
    Application settings loaded from environment variables
    """
    model_config = SettingsConfigDict(
        env_file = ".env",
        env_file_encoding = "utf-8",
        case_sensitive = False,
        extra = "ignore",
        hide_input_in_errors = True,
    )

    MONGO_URI: str = "mongodb://mongo:27017/siem"

    REDIS_URL: str = "redis://redis:6379/0"

    DATABASE_TIMEOUT_SECONDS: float = 3.0
    REDIS_RETRY_SECONDS: float = 2.0
    MONGO_QUERY_SECONDS: float = 20.0
    MONGO_INDEX_SECONDS: float = 600.0

    SECRET_KEY: str = INSECURE_SECRET_KEY
    JWT_ALGORITHM: str = "HS256"
    JWT_EXPIRATION_HOURS: int = 24

    CORS_ORIGINS: list[str] = ["http://localhost:5173"]
    MAX_REQUEST_BYTES: int = 65_536

    LOG_STREAM_KEY: str = "siem:logs"
    ALERT_STREAM_KEY: str = "siem:alerts"
    STREAM_MAXLEN: int = 10000
    STREAM_TEXT_LENGTH: int = 128
    STREAM_READ_COUNT: int = 10
    STREAM_BLOCK_MS: int = 2000
    STREAM_CATCH_UP_COUNT: int = 1000
    SSE_READ_COUNT: int = 50
    SSE_BLOCK_MS: int = 2000
    SSE_MAX_SECONDS: int = 300
    CONSUMER_GROUP: str = "siem-correlation"
    CONSUMER_NAME: str = "engine-1"

    SCENARIO_PLAYBOOK_DIR: str = str(Path(__file__).parent / "scenarios" / "playbooks")
    SCENARIO_MIN_SPEED: float = 0.1
    SCENARIO_MAX_SPEED: float = 10.0
    SCENARIO_POLL_SECONDS: float = 0.5
    SCENARIO_ENDED_SECONDS: int = 300

    CORRELATION_COOLDOWN_SECONDS: int = 300
    CORRELATION_RULE_CACHE_SECONDS: int = 30
    CORRELATION_SWEEP_SECONDS: int = 60
    CORRELATION_ERROR_BACKOFF_SECONDS: float = 1.0
    CORRELATION_MAX_EVENTS: int = 200_000
    RULE_TEST_MAX_HOURS: int = 72
    RULE_TEST_MAX_ALERTS: int = 100
    RULE_TEST_SECONDS: float = 15.0

    DEFAULT_PAGE_SIZE: int = 50
    MAX_PAGE_SIZE: int = 200
    MAX_PAGE: int = 1_000_000
    EVENT_TYPES_MAX: int = 500

    TIMELINE_DEFAULT_HOURS: int = 24
    TIMELINE_MAX_HOURS: int = 720
    TIMELINE_BUCKET_MINUTES: int = 15
    TIMELINE_MAX_BUCKETS: int = 3000
    TOP_SOURCES_LIMIT: int = 10
    TOP_SOURCES_MAX: int = 100

    RATELIMIT_STRATEGY: str = "moving-window"
    RATELIMIT_HEADERS_ENABLED: bool = True
    RATELIMIT_DEFAULT: str = "200/minute"
    RATELIMIT_AUTH: str = "10/minute"
    RATELIMIT_INGEST: str = "600/minute"

    LOG_LEVEL: str = "INFO"
    DEBUG: bool = False

    @field_validator("MONGO_URI")
    @classmethod
    def require_a_database_name(cls, uri: str) -> str:
        """
        Refuse an address under which MongoEngine would pick a database itself
        """
        if not urlsplit(uri).path.strip("/"):
            raise ValueError(
                "MONGO_URI has to end with the name of the database, as in "
                "mongodb://mongo:27017/siem. MONGO_DB is not read"
            )
        return uri

    @model_validator(mode = "after")
    def require_a_real_secret_key(self) -> Self:
        """
        Refuse to sign sessions with a key that anyone can read on GitHub
        """
        is_published = "change-me" in self.SECRET_KEY
        is_short = len(self.SECRET_KEY) < SECRET_KEY_MIN_LENGTH
        if not self.DEBUG and (is_published or is_short):
            raise ValueError(
                "Set SECRET_KEY to a random value of at least "
                f"{SECRET_KEY_MIN_LENGTH} characters, for example the output "
                "of: openssl rand -hex 32"
            )
        return self

    @model_validator(mode = "after")
    def require_reads_that_end_in_time(self) -> Self:
        """
        Refuse to wait for new messages longer than for Redis itself

        A quiet stream would otherwise look exactly like a server that
        hangs
        """
        longest = max(self.STREAM_BLOCK_MS, self.SSE_BLOCK_MS) / 1000
        if longest >= self.DATABASE_TIMEOUT_SECONDS:
            raise ValueError(
                "STREAM_BLOCK_MS and SSE_BLOCK_MS have to be shorter than "
                "DATABASE_TIMEOUT_SECONDS"
            )
        return self


settings = Settings()
