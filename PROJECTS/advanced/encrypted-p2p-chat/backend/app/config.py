"""
©AngelaMos | 2026
config.py
"""

from datetime import timedelta
from pathlib import Path
from typing import Literal, Self
from functools import lru_cache
from urllib.parse import urlsplit

from pydantic import (
    PostgresDsn,
    RedisDsn,
    field_validator,
    model_validator,
    ValidationInfo,
)
from pydantic_settings import (
    BaseSettings,
    SettingsConfigDict,
)


# User field lengths
USERNAME_MIN_LENGTH = 3
USERNAME_MAX_LENGTH = 50
USERNAME_PATTERN = r"^[A-Za-z0-9_-]+$"
DISPLAY_NAME_MIN_LENGTH = 1
DISPLAY_NAME_MAX_LENGTH = 100
DISPLAY_NAME_PATTERN = r"^[\p{L}\p{M}\p{N} '._-]+$"
DEVICE_NAME_MAX_LENGTH = 100

# User search
USER_SEARCH_MIN_LENGTH = 2
USER_SEARCH_DEFAULT_LIMIT = 10
USER_SEARCH_MAX_LIMIT = 50

# Credential field lengths
CREDENTIAL_ID_MAX_LENGTH = 512
PUBLIC_KEY_MAX_LENGTH = 1024
AAGUID_MAX_LENGTH = 64
ATTESTATION_TYPE_MAX_LENGTH = 50
TRANSPORT_MAX_LENGTH = 200

# Message field lengths
MESSAGE_ID_MAX_LENGTH = 64
ROOM_ID_MAX_LENGTH = 64
TEMP_ID_MAX_LENGTH = 64
NONCE_MAX_LENGTH = 32
HEADER_MAX_LENGTH = 2048
ENCRYPTED_CONTENT_MAX_LENGTH = 50000

# Pagination defaults
DEFAULT_MESSAGE_LIMIT = 50
MAX_MESSAGE_LIMIT = 200

# WebSocket message types
WS_MESSAGE_TYPE_ENCRYPTED = "encrypted_message"
WS_MESSAGE_TYPE_TYPING = "typing"
WS_MESSAGE_TYPE_PRESENCE = "presence"
WS_MESSAGE_TYPE_RECEIPT = "receipt"
WS_MESSAGE_TYPE_HEARTBEAT = "heartbeat"
WS_MESSAGE_TYPE_ERROR = "error"

# WebSocket close codes, where 4000 and up belong to the application
WS_CLOSE_NORMAL = 1000
WS_CLOSE_UNAUTHENTICATED = 4401
WS_CLOSE_FORBIDDEN_ORIGIN = 4403

# Longest a message may wait to leave before its socket is given up,
# counted from when it was queued so that a slow reader cannot build a backlog
WS_SEND_TIMEOUT_SECONDS = 30.0

# How fast one socket may talk to the server before it is made to wait
WS_BURST = 100
WS_MESSAGES_PER_SECOND = 20.0

# Public key max base64 lengths stored server-side
IDENTITY_KEY_LENGTH = 64
SIGNED_PREKEY_LENGTH = 64
ONE_TIME_PREKEY_LENGTH = 64
SIGNATURE_LENGTH = 128
ONE_TIME_PREKEYS_PER_UPLOAD = 200

# How the message feed picks up again after losing SurrealDB
SURREAL_RECONNECT_SECONDS = 2.0
SURREAL_REPLAY_OVERLAP = timedelta(seconds = 5)
SURREAL_REPLAY_MEMORY = 1000

# Redis connection pool
REDIS_MAX_CONNECTIONS = 50

# Client signed prekey rotation cadence
SIGNED_PREKEY_ROTATION_HOURS = 48

# Server defaults
DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 8000

# WebAuthn challenge settings
WEBAUTHN_CHALLENGE_TTL_SECONDS = 600
WEBAUTHN_CHALLENGE_BYTES = 32

# Session settings
SESSION_TTL_SECONDS = 60 * 60 * 24
SESSION_COOKIE_NAME = "chat_session"
SESSION_TOKEN_BYTES = 32

# WebAuthn user handle
WEBAUTHN_USER_HANDLE_BYTES = 64

# Rate limit defaults (used by slowapi)
RATE_LIMIT_REGISTER_BEGIN = "5/minute"
RATE_LIMIT_AUTH_BEGIN = "10/minute"
RATE_LIMIT_AUTH_COMPLETE = "10/minute"
RATE_LIMIT_USER_SEARCH = "30/minute"
RATE_LIMIT_PREKEY_BUNDLE = "30/minute"
RATE_LIMIT_WINDOW_SECONDS = 60.0

# Values that ship in .env.example and must never reach production
EXAMPLE_SECRET_MARKER = "change-this"
MIN_PRODUCTION_SECRET_LENGTH = 16

# Application metadata
APP_VERSION = "1.0.0"
APP_STATUS = "running"
APP_DESCRIPTION = "End to end encrypted P2P chat with Double Ratchet and WebAuthn"

# Middleware settings
GZIP_MINIMUM_SIZE = 1000


class Settings(BaseSettings):
    """
    Application settings with environment variable support
    """
    model_config = SettingsConfigDict(
        env_file = Path(__file__).resolve().parents[2] / ".env",
        env_file_encoding = "utf-8",
        case_sensitive = False,
        extra = "ignore",
        hide_input_in_errors = True,
    )

    ENV: Literal["development", "production", "testing"] = "development"
    DEBUG: bool = False
    APP_NAME: str = "encrypted-p2p-chat"

    POSTGRES_HOST: str = "localhost"
    POSTGRES_PORT: int = 5432
    POSTGRES_DB: str = "chat_auth"
    POSTGRES_USER: str = "chat_user"
    POSTGRES_PASSWORD: str = ""
    DATABASE_URL: PostgresDsn | None = None
    DB_POOL_SIZE: int = 20
    DB_MAX_OVERFLOW: int = 40

    SURREAL_HOST: str = "localhost"
    SURREAL_PORT: int = 8000
    SURREAL_USER: str = "root"
    SURREAL_PASSWORD: str
    SURREAL_NAMESPACE: str = "chat"
    SURREAL_DATABASE: str = "production"
    SURREAL_URL: str | None = None

    REDIS_HOST: str = "localhost"
    REDIS_PORT: int = 6379
    REDIS_PASSWORD: str = ""
    REDIS_URL: RedisDsn | None = None

    RP_ID: str = "localhost"
    RP_NAME: str = "Encrypted P2P Chat"
    RP_ORIGIN: str = "http://localhost:38180"

    CORS_ORIGINS: list[str] = []

    WS_HEARTBEAT_INTERVAL: int = 30
    WS_MAX_CONNECTIONS_PER_USER: int = 5

    RATE_LIMIT_MESSAGES_PER_MINUTE: int = 60

    @field_validator("RP_ORIGIN")
    @classmethod
    def drop_trailing_slash(cls, v: str) -> str:
        """
        Match the form browsers send, which never ends in a slash
        """
        return v.rstrip("/")

    @field_validator("DATABASE_URL", mode = "before")
    @classmethod
    def assemble_db_connection(cls, v: str | None, info: ValidationInfo) -> str:
        """
        Build PostgreSQL connection URL if not provided
        """
        if v:
            return v
        data = info.data
        return (
            f"postgresql+asyncpg://{data['POSTGRES_USER']}:{data['POSTGRES_PASSWORD']}"
            f"@{data['POSTGRES_HOST']}:{data['POSTGRES_PORT']}/{data['POSTGRES_DB']}"
        )

    @field_validator("SURREAL_URL", mode = "before")
    @classmethod
    def assemble_surreal_connection(cls, v: str | None, info: ValidationInfo) -> str:
        """
        Build SurrealDB WebSocket URL if not provided
        """
        if v:
            return v
        data = info.data
        return f"ws://{data['SURREAL_HOST']}:{data['SURREAL_PORT']}"

    @field_validator("REDIS_URL", mode = "before")
    @classmethod
    def assemble_redis_connection(cls, v: str | None, info: ValidationInfo) -> str:
        """
        Build Redis connection URL if not provided
        """
        if v:
            return v
        data = info.data
        password_part = f":{data['REDIS_PASSWORD']}@" if data["REDIS_PASSWORD"] else ""
        return f"redis://{password_part}{data['REDIS_HOST']}:{data['REDIS_PORT']}"

    @model_validator(mode = "after")
    def refuse_unsafe_production(self) -> Self:
        """
        Stop production from starting on example secrets, with debug
        output on, or with a passkey origin browsers will refuse
        """
        if not self.is_production:
            return self

        problems = [
            f"{name} is missing, too short, or still the example value"
            for name, secret in self._secrets().items()
            if len(secret) < MIN_PRODUCTION_SECRET_LENGTH
            or EXAMPLE_SECRET_MARKER in secret
        ]
        if self.DEBUG:
            problems.append("DEBUG must be false")

        origin = urlsplit(self.RP_ORIGIN)
        host = origin.hostname or ""
        if origin.scheme != "https" and host != "localhost":
            problems.append("RP_ORIGIN must use https outside localhost")
        if host != self.RP_ID and not host.endswith(f".{self.RP_ID}"):
            problems.append("RP_ID must be the RP_ORIGIN host or a parent of it")

        if problems:
            raise ValueError("; ".join(problems))
        return self

    def _secrets(self) -> dict[str, str]:
        postgres = self.DATABASE_URL.hosts()[0] if self.DATABASE_URL else None
        return {
            "POSTGRES_PASSWORD": (postgres and postgres["password"]) or "",
            "SURREAL_PASSWORD": self.SURREAL_PASSWORD,
        }

    @property
    def allowed_origins(self) -> frozenset[str]:
        """
        Origins whose pages may open a WebSocket with a user's cookie
        """
        return frozenset({self.RP_ORIGIN, *self.CORS_ORIGINS})

    @property
    def is_production(self) -> bool:
        """
        Check if running in production environment
        """
        return self.ENV == "production"

    @property
    def is_development(self) -> bool:
        """
        Check if running in development environment
        """
        return self.ENV == "development"


@lru_cache
def get_settings() -> Settings:
    """
    Get cached settings instance using lru_cache
    """
    return Settings()  # type: ignore[call-arg]


settings = get_settings()

# Export settings fields as module-level constants for imports
WS_HEARTBEAT_INTERVAL = settings.WS_HEARTBEAT_INTERVAL
WS_MAX_CONNECTIONS_PER_USER = settings.WS_MAX_CONNECTIONS_PER_USER
