"""
ⒸAngelaMos | 2026
config.py

Settings of the backend, from environment variables and .env

They are checked when the module is imported, so a wrong or missing
value stops the backend before it takes a request. The constants and
enums of core are passed on from here, and other modules import them
from config.

Key exports:
  Settings - all settings with their defaults and limits
  settings - the instance that the backend reads

Connects to:
  constants.py, enums.py - the source of the names in __all__
  field_types.py - checks ADMIN_EMAIL with NormalizedEmail
  env.py - takes DATABASE_URL for the migrations
"""

from pathlib import Path
from typing import Literal
from functools import lru_cache

from pydantic import (
    Field,
    RedisDsn,
    SecretStr,
    PostgresDsn,
    model_validator,
)
from pydantic_settings import (
    BaseSettings,
    SettingsConfigDict,
)

from core.constants import (
    API_PREFIX,
    API_VERSION,
    ASSET_DESCRIPTION_MAX_LENGTH,
    ASSET_IDENTIFIER_MAX_LENGTH,
    COMMENTS_PER_PAGE,
    COMMENT_MAX_LENGTH,
    COMPANY_NAME_MAX_LENGTH,
    CORRELATION_ID_HEADER,
    CURRENCY_MAX_LENGTH,
    CWE_ID_MAX_LENGTH,
    DATABASE_CONNECT_TIMEOUT_SECONDS,
    DATABASE_POOL_TIMEOUT_SECONDS,
    DATABASE_STATEMENT_TIMEOUT_SECONDS,
    DEVELOPMENT_KEY_PREFIX,
    DEVICE_ID_MAX_LENGTH,
    DEVICE_NAME_MAX_LENGTH,
    EMAIL_MAX_LENGTH,
    FILENAME_MAX_LENGTH,
    FULL_NAME_MAX_LENGTH,
    HEALTH_CHECK_TIMEOUT_SECONDS,
    INTEGER_MAX,
    IP_ADDRESS_MAX_LENGTH,
    MIME_TYPE_MAX_LENGTH,
    PASSWORD_HASHING_THREADS,
    PASSWORD_HASH_MAX_LENGTH,
    PASSWORD_MAX_LENGTH,
    PASSWORD_MIN_LENGTH,
    PROGRAM_ASSETS_MAX,
    PROGRAM_DESCRIPTION_MAX_LENGTH,
    PROGRAM_EXCERPT_LENGTH,
    PROGRAM_NAME_MAX_LENGTH,
    PROGRAM_RULES_MAX_LENGTH,
    PROGRAM_SLUGS_RESERVED,
    PROGRAM_SLUG_MAX_LENGTH,
    PYDANTIC_MESSAGE_PREFIX,
    REDIS_RETRY_SECONDS,
    REDIS_TIMEOUT_SECONDS,
    REPORT_DESCRIPTION_MAX_LENGTH,
    REPORT_IMPACT_MAX_LENGTH,
    REPORT_STEPS_MAX_LENGTH,
    REPORT_TITLE_MAX_LENGTH,
    RESPONSE_SLA_HOURS_DEFAULT,
    RESPONSE_SLA_HOURS_MAX,
    RESPONSE_SLA_HOURS_MIN,
    SQLSTATES_WITHOUT_CONNECTION,
    SQLSTATE_DEADLOCK_DETECTED,
    SQLSTATE_FOREIGN_KEY_VIOLATION,
    SQLSTATE_UNIQUE_VIOLATION,
    STORAGE_PATH_MAX_LENGTH,
    TOKEN_HASH_LENGTH,
    TOKEN_REUSE_GRACE_SECONDS,
    WEBSITE_MAX_LENGTH,
)
from core.enums import (
    AssetType,
    Currency,
    Environment,
    HealthStatus,
    ProgramStatus,
    ProgramVisibility,
    ReportStatus,
    SafeEnum,
    Severity,
    TokenType,
    UserRole,
)
from core.field_types import NormalizedEmail


__all__ = [
    "API_PREFIX",
    "API_VERSION",
    "ASSET_DESCRIPTION_MAX_LENGTH",
    "ASSET_IDENTIFIER_MAX_LENGTH",
    "COMMENTS_PER_PAGE",
    "COMMENT_MAX_LENGTH",
    "COMPANY_NAME_MAX_LENGTH",
    "CORRELATION_ID_HEADER",
    "CURRENCY_MAX_LENGTH",
    "CWE_ID_MAX_LENGTH",
    "DATABASE_CONNECT_TIMEOUT_SECONDS",
    "DATABASE_POOL_TIMEOUT_SECONDS",
    "DATABASE_STATEMENT_TIMEOUT_SECONDS",
    "DEVELOPMENT_KEY_PREFIX",
    "DEVICE_ID_MAX_LENGTH",
    "DEVICE_NAME_MAX_LENGTH",
    "EMAIL_MAX_LENGTH",
    "FILENAME_MAX_LENGTH",
    "FULL_NAME_MAX_LENGTH",
    "HEALTH_CHECK_TIMEOUT_SECONDS",
    "INTEGER_MAX",
    "IP_ADDRESS_MAX_LENGTH",
    "MIME_TYPE_MAX_LENGTH",
    "PASSWORD_HASHING_THREADS",
    "PASSWORD_HASH_MAX_LENGTH",
    "PASSWORD_MAX_LENGTH",
    "PASSWORD_MIN_LENGTH",
    "PROGRAM_ASSETS_MAX",
    "PROGRAM_DESCRIPTION_MAX_LENGTH",
    "PROGRAM_EXCERPT_LENGTH",
    "PROGRAM_NAME_MAX_LENGTH",
    "PROGRAM_RULES_MAX_LENGTH",
    "PROGRAM_SLUGS_RESERVED",
    "PROGRAM_SLUG_MAX_LENGTH",
    "PYDANTIC_MESSAGE_PREFIX",
    "REDIS_RETRY_SECONDS",
    "REDIS_TIMEOUT_SECONDS",
    "REPORT_DESCRIPTION_MAX_LENGTH",
    "REPORT_IMPACT_MAX_LENGTH",
    "REPORT_STEPS_MAX_LENGTH",
    "REPORT_TITLE_MAX_LENGTH",
    "RESPONSE_SLA_HOURS_DEFAULT",
    "RESPONSE_SLA_HOURS_MAX",
    "RESPONSE_SLA_HOURS_MIN",
    "SQLSTATES_WITHOUT_CONNECTION",
    "SQLSTATE_DEADLOCK_DETECTED",
    "SQLSTATE_FOREIGN_KEY_VIOLATION",
    "SQLSTATE_UNIQUE_VIOLATION",
    "STORAGE_PATH_MAX_LENGTH",
    "TOKEN_HASH_LENGTH",
    "TOKEN_REUSE_GRACE_SECONDS",
    "WEBSITE_MAX_LENGTH",
    "AssetType",
    "Currency",
    "Environment",
    "HealthStatus",
    "ProgramStatus",
    "ProgramVisibility",
    "ReportStatus",
    "SafeEnum",
    "Settings",
    "Severity",
    "TokenType",
    "UserRole",
    "get_settings",
    "settings",
]

_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
_ENV_FILE = _PROJECT_ROOT / ".env"


class Settings(BaseSettings):
    """
    Application settings loaded from environment variables
    """
    model_config = SettingsConfigDict(
        env_file = _ENV_FILE,
        env_file_encoding = "utf-8",
        env_ignore_empty = True,
        case_sensitive = False,
        extra = "ignore",
        hide_input_in_errors = True,
    )

    APP_NAME: str = "bug-bounty-platform"
    APP_VERSION: str = "1.0.0"
    APP_SUMMARY: str = "Developed by CarterPerez-dev"
    APP_DESCRIPTION: str = "Bug bounty programs, vulnerability reports, triage and bounties"
    APP_CONTACT_NAME: str = "AngelaMos LLC"
    APP_CONTACT_EMAIL: str = "support@certgames.com"
    APP_LICENSE_NAME: str = "AGPL-3.0"
    APP_LICENSE_URL: str = "https://github.com/CarterPerez-dev/Cybersecurity-Projects/blob/main/LICENSE"

    ENVIRONMENT: Environment = Environment.DEVELOPMENT
    DEBUG: bool = False

    DATABASE_URL: PostgresDsn
    DB_POOL_SIZE: int = Field(default = 15, ge = 5, le = 100)
    DB_MAX_OVERFLOW: int = Field(default = 5, ge = 0, le = 50)
    DB_POOL_RECYCLE: int = Field(default = 1800, ge = 300)

    SECRET_KEY: SecretStr = Field(..., min_length = 32)
    JWT_ALGORITHM: Literal["HS256", "HS384", "HS512"] = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = Field(default = 15, ge = 5, le = 60)
    REFRESH_TOKEN_EXPIRE_DAYS: int = Field(default = 7, ge = 1, le = 30)

    ADMIN_EMAIL: NormalizedEmail | None = None

    REDIS_URL: RedisDsn | None = None

    CORS_ORIGINS: list[str] = []
    CORS_ALLOW_CREDENTIALS: bool = True
    CORS_ALLOW_METHODS: list[str] = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
    CORS_ALLOW_HEADERS: list[str] = ["*"]

    RATE_LIMIT_DEFAULT: str = "100/minute"
    RATE_LIMIT_AUTH: str = "20/minute"

    PAGINATION_DEFAULT_SIZE: int = Field(default = 20, ge = 1, le = 100)
    PAGINATION_MAX_SIZE: int = Field(default = 100, ge = 1, le = 500)

    LOG_LEVEL: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"

    @model_validator(mode = "after")
    def validate_security_settings(self) -> "Settings":
        """
        Refuse settings that would leave the deployment open
        """
        if self.ENVIRONMENT == Environment.PRODUCTION and self.DEBUG:
            raise ValueError("DEBUG must be False in production")

        secret_key = self.SECRET_KEY.get_secret_value()
        if (secret_key.startswith(DEVELOPMENT_KEY_PREFIX)
                and self.ENVIRONMENT != Environment.DEVELOPMENT):
            raise ValueError(
                "SECRET_KEY is a public development key, "
                "generate one with: openssl rand -hex 32"
            )

        if self.CORS_ALLOW_CREDENTIALS and "*" in self.CORS_ORIGINS:
            raise ValueError(
                "CORS_ORIGINS cannot be * while CORS_ALLOW_CREDENTIALS is on, "
                "list the origins that need access"
            )

        return self


@lru_cache
def get_settings() -> Settings:
    """
    Cached settings instance to avoid repeated env parsing
    """
    return Settings()


settings = get_settings()
