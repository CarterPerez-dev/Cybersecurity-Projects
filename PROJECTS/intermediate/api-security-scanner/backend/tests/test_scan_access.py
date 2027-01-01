"""
©AngelaMos | 2026
test_scan_access.py

Tests that a scan belongs to one account alone

Two users share the database. The neighbor has to find the same answers for
the scan of the owner as for one that was never made, since a different one
would tell which IDs are in use.

Tests:
  reading, listing, and deleting - possible for the owner, not for the neighbor
  routes - none of them answers without a login

Connects to:
  scan_service.py, scan_repository.py - ask the database for the owner's scans
  dependencies.py - get_current_user() refuses whoever is not logged in
  conftest.py, fake_target.py - client, both accounts, and the target
"""

import pytest
from fastapi.testclient import TestClient

from core.database import SessionLocal
from models.TestResult import TestResult as StoredResult
from tests.fake_target import FakeTarget, answer


Headers = dict[str, str]


def start_scan(client: TestClient, user: Headers) -> int:
    """
    Run a scan for a user and return its ID
    """
    response = client.post(
        "/scans/",
        headers = user,
        json = {
            "target_url": "http://target.test/",
            "tests_to_run": ["auth"]
        },
    )
    return response.json()["id"]


def list_scans(client: TestClient, user: Headers) -> list[int]:
    """
    IDs of the scans that a user gets to see
    """
    return [scan["id"] for scan in client.get("/scans/", headers = user).json()]


@pytest.fixture
def scan_id(client: TestClient, account: Headers, target: FakeTarget) -> int:
    """
    Scan of the owner
    """
    target.handler = answer(401)
    return start_scan(client, account)


def test_owner_can_read_a_scan(
    client: TestClient,
    account: Headers,
    scan_id: int,
) -> None:
    response = client.get(f"/scans/{scan_id}", headers = account)

    assert response.status_code == 200
    assert response.json()["id"] == scan_id


def test_everybody_has_a_list_of_their_own(
    client: TestClient,
    account: Headers,
    neighbor: Headers,
    scan_id: int,
) -> None:
    assert list_scans(client, neighbor) == []

    scan_of_the_neighbor = start_scan(client, neighbor)

    assert list_scans(client, neighbor) == [scan_of_the_neighbor]
    assert list_scans(client, account) == [scan_id]


@pytest.mark.parametrize("method", ["GET", "DELETE"])
def test_scan_of_somebody_else_looks_like_one_that_does_not_exist(
    client: TestClient,
    neighbor: Headers,
    scan_id: int,
    method: str,
) -> None:
    taken, free = (
        client.request(method, f"/scans/{number}", headers = neighbor)
        for number in (scan_id, scan_id + 1)
    )

    assert taken.status_code == free.status_code == 404
    assert taken.json() == free.json()


def test_scan_survives_the_attempt_of_somebody_else_to_delete_it(
    client: TestClient,
    account: Headers,
    neighbor: Headers,
    scan_id: int,
) -> None:
    client.delete(f"/scans/{scan_id}", headers = neighbor)

    assert list_scans(client, account) == [scan_id]


def test_owner_can_delete_a_scan_with_its_results(
    client: TestClient,
    account: Headers,
    scan_id: int,
) -> None:
    assert client.delete(f"/scans/{scan_id}", headers = account).status_code == 204

    assert client.get(f"/scans/{scan_id}", headers = account).status_code == 404
    with SessionLocal() as db:
        assert db.query(StoredResult).count() == 0


@pytest.mark.parametrize(
    ("method",
     "path"),
    [
        ("POST",
         "/scans/"),
        ("GET",
         "/scans/"),
        ("GET",
         "/scans/1"),
        ("DELETE",
         "/scans/1")
    ],
)
def test_no_route_answers_without_a_login(
    client: TestClient,
    method: str,
    path: str,
) -> None:
    assert client.request(method, path).status_code == 401
