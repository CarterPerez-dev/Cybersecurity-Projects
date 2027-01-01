"""
©AngelaMos | 2026
test_config.py

Tests for the settings that a deployment starts with

Settings are built from environment variables alone, so a .env in this
checkout changes nothing. The environment fixture stands for a production
container in which nothing optional is set.

Tests:
  A blank variable counts as unset, which stops the start for SECRET_KEY
  A development key is refused in production and staging
  No foreign origin is allowed by default, and * only without cookies
  The error that stops the start prints no secret

Connects to:
  config.py - Settings, the class under test
  conftest.py - sets DATABASE_URL, which has no default
"""

import secrets

import pytest
from pydantic import ValidationError

from config import Environment, Settings


DEVELOPMENT_KEY = "dev-only-change-this-in-production-minimum-32-characters-long"


@pytest.fixture
def environment(monkeypatch: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    """
    Process environment of a production container with nothing optional set
    """
    for name in Settings.model_fields.keys() - {"DATABASE_URL"}:
        monkeypatch.delenv(name, raising = False)
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("SECRET_KEY", secrets.token_hex(32))
    return monkeypatch


def load() -> Settings:
    """
    Settings built from environment variables alone
    """
    return Settings(_env_file = None)


def test_blank_variable_counts_as_unset(environment: pytest.MonkeyPatch):
    """
    Compose passes a blank line in .env on as an empty string
    """
    environment.setenv("ADMIN_EMAIL", "")
    environment.setenv("DB_POOL_SIZE", "")

    settings = load()

    assert settings.ADMIN_EMAIL is None
    assert "DB_POOL_SIZE" not in settings.model_fields_set


def test_blank_secret_key_is_reported_as_missing(environment: pytest.MonkeyPatch):
    """
    A secret nobody filled in stops the start and names the variable
    """
    environment.setenv("SECRET_KEY", "")

    with pytest.raises(ValidationError, match = r"SECRET_KEY\s+Field required"):
        load()


def test_admin_email_is_stored_like_account_emails(environment: pytest.MonkeyPatch):
    """
    The configured address compares equal to the one sign-up stores
    """
    environment.setenv("ADMIN_EMAIL", "Root@Example.COM")

    assert load().ADMIN_EMAIL == "root@example.com"


@pytest.mark.parametrize("name", ["production", "staging"])
def test_development_key_is_refused_outside_development(
    environment: pytest.MonkeyPatch,
    name: str,
):
    """
    Anyone can sign an admin token with a key that is public
    """
    environment.setenv("ENVIRONMENT", name)
    environment.setenv("SECRET_KEY", DEVELOPMENT_KEY)

    with pytest.raises(ValidationError, match = "SECRET_KEY"):
        load()


def test_development_key_works_in_development(environment: pytest.MonkeyPatch):
    """
    A development machine can run with a throwaway key
    """
    environment.setenv("ENVIRONMENT", "development")
    environment.setenv("SECRET_KEY", DEVELOPMENT_KEY)

    assert load().ENVIRONMENT == Environment.DEVELOPMENT


def test_refusal_does_not_print_secrets(environment: pytest.MonkeyPatch):
    """
    The error ends up in the container log
    """
    environment.setenv("DATABASE_URL", "postgresql+asyncpg://app:hunter2@db/app")
    environment.setenv("SECRET_KEY", "too-short")

    with pytest.raises(ValidationError) as refused:
        load()

    assert "hunter2" not in str(refused.value)
    assert "too-short" not in str(refused.value)


def test_no_foreign_origin_is_allowed_by_default(environment: pytest.MonkeyPatch):
    """
    The bundled frontend is served from the same origin and needs none
    """
    assert load().CORS_ORIGINS == []


@pytest.mark.parametrize("name", ["production", "staging", "development"])
def test_any_origin_is_refused_while_cookies_are_allowed(
    environment: pytest.MonkeyPatch,
    name: str,
):
    """
    Any page on the same site could read an access token from the refresh endpoint
    """
    environment.setenv("ENVIRONMENT", name)
    environment.setenv("CORS_ORIGINS", '["*"]')

    with pytest.raises(ValidationError, match = "CORS_ORIGINS"):
        load()


def test_any_origin_is_accepted_without_cookies(environment: pytest.MonkeyPatch):
    """
    A public API that ignores cookies can answer every origin
    """
    environment.setenv("CORS_ORIGINS", '["*"]')
    environment.setenv("CORS_ALLOW_CREDENTIALS", "false")

    assert load().CORS_ORIGINS == ["*"]
