"""
©AngelaMos | 2026
test_auth_api.py

Tests for sign-up, login, and the accounts that a token opens

They go through the API down to the database, since the unique index is what
decides between two sign-ups for the same address. A barrier holds both in
the hashing of the password until they are side by side.

Tests:
  /auth/register - passwords of 72 bytes at most, one account per address, and
    a refusal that does not repeat the password
  both - a password that UTF-8 cannot encode is refused like any other
  /auth/login - an unknown address gets the same answer as a wrong password,
    after the same work, also if the account is turned off
  /auth/login - a hash with another number of rounds than the settings is new
    after the first login that works
  get_current_user() - a deactivated account is locked out at once, and so is
    a deleted one, also if somebody signs up with its address again
  get_current_user() - a token of an earlier database opens no account

Connects to:
  auth_service.py - its hash_password is replaced for the barrier
  user_repository.py - finds, deactivates, and deletes the account
  security.py - makes tokens and reads them
  database.py - the tables, which are made anew for one test
  factory.py - refuse_request() answers an invalid sign-up
  conftest.py, accounts.py - client, two accounts, and their login data
"""

import json
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from fastapi.testclient import TestClient

from config import settings
from core.database import Base, SessionLocal, engine
from core.security import create_access_token, decode_token, hash_password
from repositories.user_repository import UserRepository
from services import auth_service
from tests.accounts import NEIGHBOR, OWNER, STRANGER


FITS_72_BYTES = "Aa1" + "x" * 69
TOO_LONG = {
    "73 bytes": "Aa1" + "x" * 70,
    "100 bytes": "Aa1" + "x" * 97,
    "38 characters in 73 bytes": "Aa1" + "\u00e9" * 35,
}
SENDS_JSON = {"Content-Type": "application/json"}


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


@pytest.mark.parametrize(
    ("path",
     "status"),
    [("/auth/register",
      422),
     ("/auth/login",
      401)]
)
def test_password_that_utf_8_cannot_encode_is_refused(
    client: TestClient,
    path: str,
    status: int,
) -> None:
    half_of_a_pair = json.dumps(OWNER | {"password": OWNER["password"] + "\ud800"})

    refused = client.post(path, content = half_of_a_pair, headers = SENDS_JSON)

    assert refused.status_code == status


@pytest.mark.parametrize(
    "sign_up",
    [
        OWNER | {
            "password": "no-capital-letter-1"
        },
        {
            "password": OWNER["password"]
        },
    ],
    ids = ["password is refused",
           "address is missing"],
)
def test_answer_to_a_refused_sign_up_does_not_repeat_the_password(
    client: TestClient,
    sign_up: dict[str,
                  str],
) -> None:
    refused = client.post("/auth/register", json = sign_up)

    assert refused.status_code == 422
    assert refused.json()["detail"][0]["msg"]
    assert sign_up["password"] not in refused.text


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


def find_hash(address: str) -> str:
    """
    Read the password hash of an account from the database
    """
    with SessionLocal() as db:
        return UserRepository.get_by_email(db, address).hashed_password


def count_rounds(hashed_password: str) -> int:
    """
    Read from a hash how much work it took
    """
    return int(hashed_password.split("$")[2])


@pytest.fixture
def three_kinds_of_address(client: TestClient) -> None:
    """
    OWNER can log in, NEIGHBOR is turned off, and STRANGER has no account
    """
    for person in (OWNER, NEIGHBOR):
        client.post("/auth/register", json = person)

    with SessionLocal() as db:
        user = UserRepository.get_by_email(db, NEIGHBOR["email"])
        UserRepository.update_active_status(db, user.id, False)


for_each_kind_of_address = pytest.mark.parametrize(
    "credentials",
    [OWNER,
     NEIGHBOR,
     STRANGER],
    ids = ["active",
           "turned off",
           "unknown"],
)


@pytest.mark.usefixtures("three_kinds_of_address")
def test_unknown_address_and_wrong_password_get_the_same_answer(
    client: TestClient,
) -> None:
    answers = [
        client.post("/auth/login",
                    json = person | {"password": FITS_72_BYTES})
        for person in (OWNER, NEIGHBOR, STRANGER)
    ]

    assert [answer.status_code for answer in answers] == [401, 401, 401]
    assert len({answer.text for answer in answers}) == 1


@pytest.mark.usefixtures("three_kinds_of_address")
@for_each_kind_of_address
def test_refused_login_takes_the_same_work_for_every_address(
    monkeypatch: pytest.MonkeyPatch,
    client: TestClient,
    credentials: dict[str,
                      str],
) -> None:
    rounds = []

    def refuse(_password: bytes, hashed: bytes) -> bool:
        rounds.append(count_rounds(hashed.decode()))
        return False

    monkeypatch.setattr("bcrypt.checkpw", refuse)

    assert client.post("/auth/login", json = credentials).status_code == 401
    assert rounds == [settings.BCRYPT_ROUNDS]


@pytest.mark.usefixtures("three_kinds_of_address")
@for_each_kind_of_address
def test_overlong_login_password_does_not_tell_accounts_apart(
    client: TestClient,
    credentials: dict[str,
                      str],
) -> None:
    overlong = credentials | {"password": TOO_LONG["73 bytes"]}

    assert client.post("/auth/login", json = overlong).status_code == 401


@pytest.mark.parametrize(("before", "after"), [(4, 5), (5, 4)])
def test_first_login_after_a_change_of_the_rounds_renews_the_hash(
    monkeypatch: pytest.MonkeyPatch,
    client: TestClient,
    before: int,
    after: int,
) -> None:
    monkeypatch.setattr(settings, "BCRYPT_ROUNDS", before)
    client.post("/auth/register", json = OWNER)
    first_hash = find_hash(OWNER["email"])
    monkeypatch.setattr(settings, "BCRYPT_ROUNDS", after)

    wrong_password = OWNER | {"password": FITS_72_BYTES}
    assert client.post("/auth/login", json = wrong_password).status_code == 401
    assert find_hash(OWNER["email"]) == first_hash

    assert client.post("/auth/login", json = OWNER).status_code == 200
    new_hash = find_hash(OWNER["email"])
    assert count_rounds(new_hash) == after

    assert client.post("/auth/login", json = OWNER).status_code == 200
    assert find_hash(OWNER["email"]) == new_hash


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


def test_token_of_a_login_names_its_account(client: TestClient) -> None:
    for credentials in (OWNER, NEIGHBOR):
        user = client.post("/auth/register", json = credentials).json()
        login = client.post("/auth/login", json = credentials).json()

        claims = decode_token(login["access_token"])
        assert (claims["sub"], claims["email"]) == (str(user["id"]), user["email"])
        bearer = {"Authorization": f"Bearer {login['access_token']}"}
        assert client.get("/scans/", headers = bearer).status_code == 200


def test_token_of_a_deleted_account_does_not_open_the_next_one(
    client: TestClient,
    account: dict[str,
                  str],
    neighbor: dict[str,
                   str],
) -> None:
    with SessionLocal() as db:
        user = UserRepository.get_by_email(db, OWNER["email"])
        UserRepository.delete(db, user.id)

    assert client.post("/auth/register", json = OWNER).status_code == 201

    assert client.get("/scans/", headers = account).status_code == 401
    assert client.get("/scans/", headers = neighbor).status_code == 200


def test_token_of_an_earlier_database_does_not_open_the_account_with_its_id(
    client: TestClient,
    account: dict[str,
                  str],
) -> None:
    Base.metadata.drop_all(bind = engine)
    Base.metadata.create_all(bind = engine)

    user = client.post("/auth/register", json = NEIGHBOR).json()

    claims = decode_token(account["Authorization"].removeprefix("Bearer "))
    assert claims["sub"] == str(user["id"])
    assert client.get("/scans/", headers = account).status_code == 401


@pytest.mark.usefixtures("account")
@pytest.mark.parametrize(
    ("claims",
     "status"),
    [
        ({
            "sub": "1",
            "email": OWNER["email"]
        },
         200),
        ({
            "sub": "1",
            "email": NEIGHBOR["email"]
        },
         401),
        ({
            "sub": "1"
        },
         401),
        ({
            "sub": OWNER["email"],
            "email": OWNER["email"]
        },
         401),
        ({
            "email": OWNER["email"]
        },
         401),
    ],
    ids = str,
)
def test_token_needs_the_id_and_the_address_of_one_account(
    client: TestClient,
    claims: dict[str,
                 str],
    status: int,
) -> None:
    bearer = {"Authorization": f"Bearer {create_access_token(claims)}"}

    assert client.get("/scans/", headers = bearer).status_code == status
