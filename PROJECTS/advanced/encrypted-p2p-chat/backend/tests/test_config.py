"""
©AngelaMos | 2026
test_config.py

Tests that production does not start with an unsafe configuration

Tests:
  A configuration that is filled in is accepted
  The passwords of .env.example are refused, and so are short and empty ones
  DEBUG, an origin without https and a foreign RP_ID are refused as well
  Development accepts a short password
  The error message does not contain the passwords
  Only the site itself and the listed origins may open a socket

Connects to:
  config.py - Settings, the class under test
  .env.example - read as if it were the .env of production
"""

from pathlib import Path
from secrets import token_hex

import pytest
from pydantic import ValidationError

from app.config import Settings


EXAMPLE = Path(__file__).resolve().parents[2] / ".env.example"
GOOD_SECRET = token_hex(16)
PRODUCTION = {
    "ENV": "production",
    "DEBUG": False,
    "POSTGRES_PASSWORD": GOOD_SECRET,
    "SURREAL_PASSWORD": GOOD_SECRET,
    "RP_ID": "chat.example.com",
    "RP_ORIGIN": "https://chat.example.com",
}


@pytest.fixture(autouse = True)
def clean_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    Take away the variables that the test package has set
    """
    for name in ("ENV", "POSTGRES_PASSWORD", "SURREAL_PASSWORD", "SURREAL_URL"):
        monkeypatch.delenv(name, raising = False)


def _settings(**changes: object) -> Settings:
    """
    Settings that are fit for production, except for the given changes
    """
    return Settings(_env_file = None, **{**PRODUCTION, **changes})


def test_a_filled_in_production_config_is_accepted() -> None:
    assert _settings().is_production


def test_production_refuses_to_start_on_the_example_file() -> None:
    with pytest.raises(ValidationError) as refusal:
        Settings(_env_file = EXAMPLE, ENV = "production")

    assert "POSTGRES_PASSWORD" in str(refusal.value)
    assert "SURREAL_PASSWORD" in str(refusal.value)


@pytest.mark.parametrize(
    "changes",
    [
        {
            "POSTGRES_PASSWORD": "change-this-password"
        },
        {
            "POSTGRES_PASSWORD": ""
        },
        {
            "SURREAL_PASSWORD": "short"
        },
        {
            "DATABASE_URL": "postgresql+asyncpg://u:change-this-password@db/chat"
        },
        {
            "DEBUG": True
        },
        {
            "RP_ORIGIN": "http://chat.example.com"
        },
        {
            "RP_ID": "example.org"
        },
    ],
)
def test_production_refuses_unsafe_values(changes: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        _settings(**changes)


def test_the_same_values_are_fine_in_development() -> None:
    assert _settings(ENV = "development", SURREAL_PASSWORD = "short").is_development


def test_a_refusal_does_not_print_the_secrets() -> None:
    with pytest.raises(ValidationError) as refusal:
        _settings(DEBUG = True)

    assert GOOD_SECRET not in str(refusal.value)


def test_only_the_site_and_listed_origins_may_open_a_socket() -> None:
    settings = _settings(
        RP_ORIGIN = "https://chat.example.com/",
        CORS_ORIGINS = ["https://admin.example.com"],
    )

    assert settings.allowed_origins == {
        "https://chat.example.com",
        "https://admin.example.com",
    }
