"""
ⒸAngelaMos | 2025
config.py

All environment variables and shared constants are centralized here

A setting comes from the environment, else from ../.env as seen from the
working directory, else from its default. The backend does not start without
DATABASE_URL, or with a SECRET_KEY that is short or still a placeholder.
With SCANNER_ALLOW_PRIVATE_TARGETS on, everybody who can register may scan
the network this server is in.

Key exports:
  settings - the instance that the whole backend reads
  Settings - every setting with its default
  BCRYPT_MAX_PASSWORD_BYTES, POSTGRES_MAX_INTEGER - limits of other software

Connects to:
  base_scanner.py, scan_service.py - limits of a test and of parallel scans
  auth.py, scans.py - rate limits and page sizes
  test_deployment.py - checks defaults against compose, nginx, and api.ts
"""

from functools import lru_cache
from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


SECRET_KEY_MIN_LENGTH = 32
SECRET_KEY_PLACEHOLDER = "change-this"
BCRYPT_MAX_PASSWORD_BYTES = 72
POSTGRES_MAX_INTEGER = 2_147_483_647


class Settings(BaseSettings):
    """
    Application settings loaded from environment variables

    Configuration values are defined here to avoid hardcoding throughout the
    application. The .env file is shared with the compose files, so keys
    without a field here are ignored
    """
    model_config = SettingsConfigDict(
        env_file = "../.env",
        env_file_encoding = "utf-8",
        case_sensitive = True,
        extra = "ignore",
        hide_input_in_errors = True,
    )

    APP_NAME: str = "API Security Tester"
    VERSION: str = "1.0.1"
    DEBUG: bool = False

    DATABASE_URL: str
    DATABASE_PATIENCE_SECONDS: int = 5

    SECRET_KEY: str
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 1440
    BCRYPT_ROUNDS: int = 12

    BACKEND_HOST: str = "0.0.0.0"
    BACKEND_PORT: int = 8000

    CORS_ORIGINS: str = "http://localhost:44173,http://localhost:44380"

    DEFAULT_RETRY_COUNT: int = 3
    DEFAULT_RETRY_BACKOFF: float = 2.0

    API_RATE_LIMIT_LOGIN: str = "20/minute"
    API_RATE_LIMIT_REGISTER: str = "15/minute"
    API_RATE_LIMIT_SCAN: str = "15/minute"
    API_RATE_LIMIT_DEFAULT: str = "100/minute"

    DEFAULT_PAGINATION_LIMIT: int = 100
    MAX_PAGINATION_LIMIT: int = 1000

    PASSWORD_MIN_LENGTH: int = 8
    EMAIL_MAX_LENGTH: int = 255
    URL_MAX_LENGTH: int = 2048
    AUTH_TOKEN_MAX_LENGTH: int = 8192

    SCANNER_ALLOW_PRIVATE_TARGETS: bool = False

    SCANNER_MAX_CONCURRENT_SCANS: int = 10
    SCANNER_MAX_CONCURRENT_SCANS_PER_CLIENT: int = 3
    SCANNER_MAX_REQUESTS_PER_TEST: int = 50
    SCANNER_MAX_RESPONSE_BYTES: int = 1_048_576
    SCANNER_CONNECTION_TIMEOUT: int = 10

    SCANNER_MAX_SECONDS_PER_TEST: int = 40

    SCANNER_REQUEST_INTERVAL_MS: int = 200
    DEFAULT_JITTER_MS: int = 100
    DEFAULT_BASELINE_SAMPLES: int = 5

    @field_validator("SECRET_KEY")
    @classmethod
    def reject_guessable_key(cls, value: str) -> str:
        """
        Refuse a signing key that anyone could use to forge a login
        """
        if len(value) < SECRET_KEY_MIN_LENGTH or SECRET_KEY_PLACEHOLDER in value:
            raise ValueError(
                f"needs at least {SECRET_KEY_MIN_LENGTH} random characters, "
                "create a key with: openssl rand -hex 32"
            )
        return value

    @property
    def cors_origins_list(self) -> list[str]:
        """
        Convert comma separated CORS origins string to list
        """
        return [origin.strip() for origin in self.CORS_ORIGINS.split(",")]


@lru_cache
def get_settings() -> Settings:
    """
    Get cached settings instance

    The @lru_cache decorator ensures settings are loaded only once
    and cached for the application lifetime.

    Returns:
        Settings: Application settings instance
    """
    return Settings()


settings = get_settings()
