"""
©AngelaMos | 2026
test_settings.py

Tests for the settings of the backend

Every test builds its own Settings and says which .env file to read, if any,
so the one of the project has no part in it.

Tests:
  SECRET_KEY - guessable keys are refused and not printed
  .env - may hold keys that only the compose files read

Connects to:
  config.py - Settings
"""

import secrets
from pathlib import Path

import pytest
from pydantic import ValidationError

from config import Settings


RANDOM_KEY = secrets.token_hex(32)


@pytest.mark.parametrize(
    "guessable",
    [
        "",
        "short-key",
        "$(openssl rand -hex 32)",
        "your-secret-key-change-this-in-production",
    ],
)
def test_guessable_signing_keys_are_refused(guessable: str) -> None:
    with pytest.raises(ValidationError, match = "openssl rand -hex 32"):
        Settings(_env_file = None, SECRET_KEY = guessable)


def test_random_signing_key_is_accepted() -> None:
    settings = Settings(_env_file = None, SECRET_KEY = RANDOM_KEY)

    assert settings.SECRET_KEY == RANDOM_KEY


def test_refused_signing_key_is_not_printed() -> None:
    with pytest.raises(ValidationError) as failure:
        Settings(_env_file = None, SECRET_KEY = "hunter2-short-key")

    assert "hunter2" not in str(failure.value)


def test_env_file_may_hold_keys_for_compose(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.delenv("SECRET_KEY")
    monkeypatch.delenv("DATABASE_URL")
    env_file = tmp_path / ".env"
    env_file.write_text(
        f"SECRET_KEY={RANDOM_KEY}\n"
        "DATABASE_URL=sqlite://\n"
        "HOST_NGINX_PORT=44380\n"
        "HOST_BACKEND_PORT=44800\n"
        "HOST_DB_PORT=44432\n"
        "HOST_FRONTEND_PORT=44173\n"
        "VITE_API_URL=http://localhost:44800\n"
    )

    settings = Settings(_env_file = env_file)

    assert settings.SECRET_KEY == RANDOM_KEY
