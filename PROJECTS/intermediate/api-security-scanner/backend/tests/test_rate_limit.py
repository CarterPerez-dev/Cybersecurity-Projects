"""
©AngelaMos | 2026
test_rate_limit.py

Tests that the limits of this API count clients, whatever they ask for

The scanner for the limits of other APIs has its own file,
test_rate_limit_scanner.py. Clients behind nginx are in test_deployment.py.

Tests:
  routes - each of them refuses what is beyond its limit
  routes of a single scan - all IDs share the limit of a client
  limiter - another client and another route have a limit of their own
  identify_client() - one IPv6 network is one client, an IPv4 address too

Connects to:
  rate_limit.py - the limiter under test
  scans.py, auth.py - the routes
  config.py - the limits
  conftest.py, fake_target.py, accounts.py - client, account, and the target
"""

from collections import Counter
from collections.abc import Iterable
from typing import Any

import pytest
from fastapi.testclient import TestClient

from config import settings
from main import app
from tests.accounts import OWNER, STRANGER
from tests.fake_target import FakeTarget, answer


REQUESTS_PER_MINUTE = int(settings.API_RATE_LIMIT_DEFAULT.partition("/")[0])
LOGINS_PER_MINUTE = int(settings.API_RATE_LIMIT_LOGIN.partition("/")[0])

SCAN = {"target_url": "http://target.test/", "tests_to_run": ["auth"]}
LIMITS = {
    "sign-up": ("POST",
                "/auth/register",
                OWNER,
                settings.API_RATE_LIMIT_REGISTER),
    "login": ("POST",
              "/auth/login",
              STRANGER,
              settings.API_RATE_LIMIT_LOGIN),
    "new scan": ("POST",
                 "/scans/",
                 SCAN,
                 settings.API_RATE_LIMIT_SCAN),
    "list": ("GET",
             "/scans/",
             None,
             settings.API_RATE_LIMIT_DEFAULT),
}


def log_in_from(addresses: Iterable[str]) -> Counter[int]:
    """
    Try one login from each address and count the answers
    """
    return Counter(
        TestClient(app,
                   client = (address,
                             50_000)).post("/auth/login",
                                           json = STRANGER).status_code
        for address in addresses
    )


@pytest.mark.parametrize(
    ("method",
     "path",
     "body",
     "limit"),
    LIMITS.values(),
    ids = LIMITS.keys(),
)
def test_route_refuses_what_is_beyond_its_limit(
    client: TestClient,
    account: dict[str,
                  str],
    target: FakeTarget,
    method: str,
    path: str,
    body: dict[str,
               Any] | None,
    limit: str,
) -> None:
    target.handler = answer(401)
    allowed = int(limit.partition("/")[0])

    answers = [
        client.request(method,
                       path,
                       headers = account,
                       json = body).status_code for _ in range(allowed + 1)
    ]

    assert [status == 429 for status in answers] == [False] * allowed + [True]


@pytest.mark.parametrize("method", ["GET", "DELETE"])
def test_counting_through_the_ids_uses_up_one_limit(
    client: TestClient,
    account: dict[str,
                  str],
    method: str,
) -> None:
    answers = Counter(
        client.request(method,
                       f"/scans/{scan_id}",
                       headers = account).status_code
        for scan_id in range(1, REQUESTS_PER_MINUTE + 11)
    )

    assert answers == {404: REQUESTS_PER_MINUTE, 429: 10}


def test_limit_of_one_client_and_route_leaves_the_others_alone(
    client: TestClient,
    account: dict[str,
                  str],
) -> None:
    for _ in range(REQUESTS_PER_MINUTE):
        client.get("/scans/1", headers = account)
    somebody_else = TestClient(app, client = ("203.0.113.9", 50_000))

    assert client.get("/scans/1", headers = account).status_code == 429
    assert client.get("/scans/", headers = account).status_code == 200
    assert somebody_else.get("/scans/1", headers = account).status_code == 404


@pytest.mark.usefixtures("client")
def test_client_cannot_move_on_within_its_ipv6_network() -> None:
    same_network = (
        f"2001:db8:0:7::{host:x}" for host in range(1, LOGINS_PER_MINUTE + 6)
    )

    assert log_in_from(same_network) == {401: LOGINS_PER_MINUTE, 429: 5}
    assert log_in_from(["2001:db8:0:8::1"]) == {401: 1}


@pytest.mark.usefixtures("client")
@pytest.mark.parametrize("prefix", ["", "::ffff:"])
def test_neighbors_in_an_ipv4_network_are_different_clients(prefix: str) -> None:
    addresses = [
        f"{prefix}198.51.100.{host}" for host in range(1, LOGINS_PER_MINUTE + 6)
    ]

    assert log_in_from(addresses) == {401: len(addresses)}
