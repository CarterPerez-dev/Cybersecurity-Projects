"""
©AngelaMos | 2026
test_auth_api.py

Tests for sign-up, login, and a deactivated account

They go through the API down to the database, since the unique index is what
decides between two sign-ups for the same address. A barrier holds both in
the hashing of the password until they are side by side.

Tests:
  /auth/register - passwords of 72 bytes at most, one account per address
  /auth/login - an overlong password gets the same answer for every address
  get_current_user() - a deactivated account is locked out at once

Connects to:
  auth_service.py - its hash_password is replaced for the barrier
  user_repository.py - deactivates the account
  conftest.py, accounts.py - client, account, OWNER, and STRANGER
"""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from fastapi.testclient import TestClient

from core.database import SessionLocal
from core.security import hash_password
from repositories.user_repository import UserRepository
from services import auth_service
from tests.accounts import OWNER, STRANGER


FITS_72_BYTES = "Aa1" + "x" * 69
TOO_LONG = {
    "73 bytes": "Aa1" + "x" * 70,
    "100 bytes": "Aa1" + "x" * 97,
    "38 characters in 73 bytes": "Aa1" + "\u00e9" * 35,
}


def test_longest_password_bcrypt_can_hash_is_accepted(client: TestClient) -> None:
    credentials = OWNER | {"password": FITS_72_BYTES}

    assert client.post("/auth/register", json = credentials).status_code == 201
    assert client.post("/auth/login", json = credentials).status_code == 200


@pytest.mark.parametrize("password", TOO_LONG.values(), ids = TOO_LONG.keys())
def test_password_bcrypt_cannot_hash_is_refused(
    client: TestClient,
    password: str,
) -> None:
    credentials = OWNER | {"password": password}

    assert client.post("/auth/register", json = credentials).status_code == 422


def test_address_can_be_registered_once(client: TestClient) -> None:
    assert client.post("/auth/register", json = OWNER).status_code == 201

    second = client.post("/auth/register", json = OWNER)

    assert second.status_code == 400
    assert second.json()["detail"] == "Email already registered"


def test_simultaneous_registrations_create_one_account(
    monkeypatch: pytest.MonkeyPatch,
    client: TestClient,
) -> None:
    both_requests = Barrier(2, timeout = 5)

    def hash_side_by_side(password: str) -> str:
        both_requests.wait()
        return hash_password(password)

    monkeypatch.setattr(auth_service, "hash_password", hash_side_by_side)

    with ThreadPoolExecutor() as pool:
        answers = [
            pool.submit(client.post,
                        "/auth/register",
                        json = OWNER) for _ in range(2)
        ]

    assert sorted(a.result().status_code for a in answers) == [201, 400]


@pytest.mark.usefixtures("account")
@pytest.mark.parametrize("credentials", [OWNER, STRANGER], ids = ["known", "unknown"])
def test_overlong_login_password_does_not_tell_accounts_apart(
    client: TestClient,
    credentials: dict[str,
                      str],
) -> None:
    overlong = credentials | {"password": TOO_LONG["73 bytes"]}

    assert client.post("/auth/login", json = overlong).status_code == 401


def test_deactivated_account_loses_access_at_once(
    client: TestClient,
    account: dict[str,
                  str],
) -> None:
    assert client.get("/scans/", headers = account).status_code == 200

    with SessionLocal() as db:
        user = UserRepository.get_by_email(db, OWNER["email"])
        UserRepository.update_active_status(db, user.id, False)

    assert client.get("/scans/", headers = account).status_code == 401
    assert client.post("/auth/login", json = OWNER).status_code == 403
