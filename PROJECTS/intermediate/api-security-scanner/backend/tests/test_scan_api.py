"""
©AngelaMos | 2026
test_scan_api.py

Tests for the scan routes, with whole scans behind them

PausedTarget stops a scan while it waits for its target, so that a test can
look at the API and the database in the meantime.

Tests:
  run_scan() - nothing stored and no connection held until the end
  run_scan() - order of the tests, concurrent scans, and lost verdicts
  ScanRequest - tokens, repeated tests, and the default of max_requests
  routes - bounds of limit, skip, and scan_id

Connects to:
  scan_service.py - scan_slots is replaced to reach the limit
  database.py, Scan.py - open connections and stored scans
  conftest.py, fake_target.py - client, account, and the target
"""

from collections.abc import Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from threading import BoundedSemaphore, Event
from typing import Any

import pytest
import requests
from fastapi.testclient import TestClient

from core.database import SessionLocal, engine
from models.Scan import Scan
from services import scan_service
from tests.fake_target import (
    Answer,
    FakeTarget,
    Handler,
    SentRequest,
    answer,
    fail,
)


ALL_TESTS = ["rate_limit", "auth", "sqli", "idor"]
PATIENCE_SECONDS = 5


def scan_request(*tests: str, **changes: Any) -> dict[str, Any]:
    """
    Build the body of a scan request
    """
    return {
        "target_url": "http://target.test/api/users",
        "tests_to_run": tests,
        "max_requests": 50,
    } | changes


class PausedTarget:
    """
    Scan target that answers nothing until it is released
    """
    def __init__(self) -> None:
        self.reached = Event()
        self.released = Event()

    def __call__(self, _: SentRequest) -> Answer:
        self.reached.set()
        self.released.wait(PATIENCE_SECONDS * 2)
        return 401, {}, "{}"


@pytest.fixture
def paused(target: FakeTarget) -> Iterator[PausedTarget]:
    """
    Keep every scan waiting for its target until the test ends
    """
    handler = PausedTarget()
    target.handler = handler
    yield handler
    handler.released.set()


@pytest.fixture
def running_scan(
    client: TestClient,
    account: dict[str,
                  str],
    paused: PausedTarget,
) -> Iterator[Future[Any]]:
    """
    Scan that waits for its target while a test looks at the API
    """
    with ThreadPoolExecutor() as pool:
        scan = pool.submit(
            client.post,
            "/scans/",
            headers = account,
            json = scan_request("auth"),
        )
        assert paused.reached.wait(PATIENCE_SECONDS)
        yield scan
        paused.released.set()


class TestWhileAScanRuns:
    """
    State of the API while a scan waits for its target
    """
    @pytest.mark.usefixtures("running_scan")
    def test_other_requests_are_answered(
        self,
        client: TestClient,
        account: dict[str,
                      str],
        paused: PausedTarget,
    ) -> None:
        with ThreadPoolExecutor() as pool:
            health = pool.submit(client.get, "/health")
            history = pool.submit(client.get, "/scans/", headers = account)
            try:
                assert health.result(PATIENCE_SECONDS).status_code == 200
                assert history.result(PATIENCE_SECONDS).json() == []
            finally:
                paused.released.set()

    @pytest.mark.usefixtures("running_scan")
    def test_no_database_connection_is_held(self) -> None:
        assert engine.pool.checkedout() == 0

    @pytest.mark.usefixtures("running_scan")
    def test_nothing_is_stored_yet(self) -> None:
        with SessionLocal() as db:
            assert db.query(Scan).count() == 0

    def test_scan_and_results_are_stored_together(
        self,
        running_scan: Future[Any],
        paused: PausedTarget,
    ) -> None:
        paused.released.set()
        response = running_scan.result(PATIENCE_SECONDS)

        assert response.status_code == 201
        with SessionLocal() as db:
            stored = db.query(Scan).one()
            assert len(stored.test_results) == 1
            assert stored.scan_date < stored.created_at


def test_scans_beyond_the_limit_are_turned_away(
    monkeypatch: pytest.MonkeyPatch,
    client: TestClient,
    account: dict[str,
                  str],
    paused: PausedTarget,
) -> None:
    monkeypatch.setattr(scan_service, "scan_slots", BoundedSemaphore(1))

    def start() -> requests.Response:
        return client.post("/scans/", headers = account, json = scan_request("auth"))

    with ThreadPoolExecutor() as pool:
        first = pool.submit(start)
        assert paused.reached.wait(PATIENCE_SECONDS)

        second = start()
        paused.released.set()

        assert second.status_code == 503
        assert int(second.headers["Retry-After"]) > 0
        assert first.result(PATIENCE_SECONDS).status_code == 201

    assert start().status_code == 201


@pytest.mark.parametrize("requested", [ALL_TESTS, ALL_TESTS[::-1]])
def test_the_rate_limit_is_tested_when_nothing_else_needs_the_target(
    client: TestClient,
    account: dict[str,
                  str],
    target: FakeTarget,
    requested: list[str],
) -> None:
    target.handler = answer(404)

    response = client.post(
        "/scans/",
        headers = account,
        json = scan_request(*requested)
    )

    order = [result["test_name"] for result in response.json()["test_results"]]
    others = [name for name in requested if name != "rate_limit"]
    assert order == [*others, "rate_limit"]


NO_USABLE_ANSWER = {
    "refused": fail(requests.ConnectionError("Connection refused")),
    "timed out": fail(requests.ReadTimeout("Read timed out.")),
    "bad certificate": fail(requests.exceptions.SSLError("certificate verify failed")),
    "404": answer(404),
    "502": answer(502),
}


@pytest.mark.parametrize("test_name", ALL_TESTS)
@pytest.mark.parametrize(
    "handler",
    NO_USABLE_ANSWER.values(),
    ids = NO_USABLE_ANSWER.keys(),
)
def test_target_without_a_usable_answer_gets_no_verdict(
    client: TestClient,
    account: dict[str,
                  str],
    target: FakeTarget,
    handler: Handler,
    test_name: str,
) -> None:
    target.handler = handler

    response = client.post("/scans/", headers = account, json = scan_request(test_name))

    assert response.status_code == 201
    assert response.json()["test_results"][0]["status"] == "error"


@pytest.mark.parametrize("test_name", ["sqli", "idor"])
def test_login_page_is_not_tested_in_place_of_the_target(
    client: TestClient,
    account: dict[str,
                  str],
    target: FakeTarget,
    test_name: str,
) -> None:
    def handler(request: SentRequest) -> Answer:
        if request.path == "/login":
            return 200, {}, "<form>"
        return 302, {"Location": "/login"}, ""

    target.handler = handler

    response = client.post(
        "/scans/",
        headers = account,
        json = scan_request(test_name,
                            auth_token = "expired.token.value"),
    )

    result = response.json()["test_results"][0]
    assert result["status"] == "error"
    assert "http://target.test/login" in result["details"]


@pytest.mark.parametrize("test_name", ["auth", "sqli", "idor"])
def test_refused_token_gets_no_verdict(
    client: TestClient,
    account: dict[str,
                  str],
    target: FakeTarget,
    test_name: str,
) -> None:
    target.handler = answer(401)

    response = client.post(
        "/scans/",
        headers = account,
        json = scan_request(test_name,
                            auth_token = "expired.token.value"),
    )

    assert response.json()["test_results"][0]["status"] == "error"


@pytest.mark.parametrize(
    "pasted",
    ["eyJ.e30.c2ln",
     "Bearer eyJ.e30.c2ln",
     "bearer  eyJ.e30.c2ln",
     " eyJ.e30.c2ln "],
)
def test_token_reaches_the_target_with_a_single_scheme(
    client: TestClient,
    account: dict[str,
                  str],
    target: FakeTarget,
    pasted: str,
) -> None:
    target.handler = answer(401)

    client.post(
        "/scans/",
        headers = account,
        json = scan_request("idor",
                            auth_token = pasted),
    )

    sent = {request.headers["Authorization"] for request in target.sent}
    assert sent == {"Bearer eyJ.e30.c2ln"}


@pytest.mark.parametrize(("length", "status"), [(8192, 201), (8193, 422)])
def test_token_has_a_maximum_length(
    client: TestClient,
    account: dict[str,
                  str],
    target: FakeTarget,
    length: int,
    status: int,
) -> None:
    target.handler = answer(401)

    response = client.post(
        "/scans/",
        headers = account,
        json = scan_request("idor",
                            auth_token = "e" * length),
    )

    assert response.status_code == status


@pytest.mark.parametrize(
    "unsendable",
    ["line\nbreak",
     "null\0byte",
     "\u043a\u043b\u044e\u0447"]
)
def test_token_no_header_can_carry_is_refused(
    client: TestClient,
    account: dict[str,
                  str],
    target: FakeTarget,
    unsendable: str,
) -> None:
    response = client.post(
        "/scans/",
        headers = account,
        json = scan_request("idor",
                            auth_token = unsendable),
    )

    assert response.status_code == 422
    assert not target.sent


def test_repeated_tests_run_once(
    client: TestClient,
    account: dict[str,
                  str],
    target: FakeTarget,
) -> None:
    target.handler = answer(401)

    response = client.post(
        "/scans/",
        headers = account,
        json = scan_request("auth",
                            "idor",
                            "auth",
                            "auth"),
    )

    names = [result["test_name"] for result in response.json()["test_results"]]
    assert names == ["auth", "idor"]


def test_request_limit_has_a_default_within_its_own_bounds(
    client: TestClient,
    account: dict[str,
                  str],
    target: FakeTarget,
) -> None:
    body = scan_request("rate_limit")
    del body["max_requests"]

    assert client.post("/scans/", headers = account, json = body).status_code == 201
    assert len(target.sent) == 50


@pytest.mark.parametrize(
    ("page",
     "status"),
    [
        ("limit=1",
         200),
        ("limit=1000",
         200),
        ("limit=0",
         422),
        ("limit=-1",
         422),
        ("limit=1001",
         422),
        ("limit=99999999999999999999",
         422),
        ("skip=0",
         200),
        ("skip=-1",
         422),
        ("skip=9223372036854775808",
         422),
    ],
)
def test_page_has_to_stay_within_the_limits(
    client: TestClient,
    account: dict[str,
                  str],
    page: str,
    status: int,
) -> None:
    assert client.get(f"/scans/?{page}", headers = account).status_code == status


@pytest.mark.parametrize("method", ["GET", "DELETE"])
@pytest.mark.parametrize(
    ("scan_id",
     "status"),
    [(1,
      404),
     (2_147_483_647,
      404),
     (2_147_483_648,
      422),
     (0,
      422)],
)
def test_id_has_to_fit_the_database_column(
    client: TestClient,
    account: dict[str,
                  str],
    method: str,
    scan_id: int,
    status: int,
) -> None:
    response = client.request(method, f"/scans/{scan_id}", headers = account)

    assert response.status_code == status
