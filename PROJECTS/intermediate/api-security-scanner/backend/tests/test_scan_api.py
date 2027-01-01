"""
©AngelaMos | 2026
test_scan_api.py

Tests for the scan routes, with whole scans behind them

PausedTarget stops a scan while it waits for its target, so that a test can
look at the API and the database in the meantime.

Tests:
  run_scan() - nothing stored and no connection held until the end
  run_scan() - order of the tests, and lost verdicts
  occupy_slot() - how many scans may run at once, in all and for one client
  TestResultCreate, TestResultResponse - text of a target that the database
    or an answer cannot hold, in a new scan and in one that is stored
  ScanRequest - tokens, repeated tests, the default of max_requests, and
    values that the answer to an invalid request cannot repeat
  routes - bounds of limit, skip, and scan_id

Connects to:
  scan_service.py - runs the scans, and counts those that are running
  config.py - limits that are lowered to reach them
  database.py, Scan.py - open connections and stored scans
  conftest.py, fake_target.py - client, two accounts, and the target
"""

import json
from collections.abc import Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from threading import Event
from typing import Any

import pytest
import requests
from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from config import settings
from core.database import SessionLocal, engine
from core.outage import DATABASE_IS_AWAY
from main import app
from models.Scan import Scan
from models.TestResult import TestResult as StoredResult
from services.scan_service import running_scans
from tests.fake_target import (
    Answer,
    FakeTarget,
    Handler,
    SentRequest,
    answer,
    fail,
)


ALL_TESTS = ["rate_limit", "auth", "sqli", "idor"]
ELSEWHERE = ("203.0.113.9", 50_000)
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
        if not self.released.wait(PATIENCE_SECONDS * 2):
            self.released.set()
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


def start_scan(client: TestClient, account: dict[str, str]) -> Any:
    """
    Run a scan with a single test
    """
    return client.post("/scans/", headers = account, json = scan_request("auth"))


def test_scans_of_all_clients_together_have_a_limit(
    monkeypatch: pytest.MonkeyPatch,
    client: TestClient,
    account: dict[str,
                  str],
    neighbor: dict[str,
                   str],
    paused: PausedTarget,
) -> None:
    monkeypatch.setattr(settings, "SCANNER_MAX_CONCURRENT_SCANS", 1)
    somebody_else = TestClient(app, client = ELSEWHERE)

    with ThreadPoolExecutor() as pool:
        first = pool.submit(start_scan, client, account)
        assert paused.reached.wait(PATIENCE_SECONDS)

        refused = start_scan(somebody_else, neighbor)
        paused.released.set()

        assert refused.status_code == 503
        assert int(refused.headers["Retry-After"]) > 0
        assert first.result(PATIENCE_SECONDS).status_code == 201

    assert start_scan(somebody_else, neighbor).status_code == 201


def test_client_cannot_take_the_slots_of_others_with_a_second_account(
    monkeypatch: pytest.MonkeyPatch,
    client: TestClient,
    account: dict[str,
                  str],
    neighbor: dict[str,
                   str],
    paused: PausedTarget,
) -> None:
    monkeypatch.setattr(settings, "SCANNER_MAX_CONCURRENT_SCANS_PER_CLIENT", 1)
    somebody_else = TestClient(app, client = ELSEWHERE)

    with ThreadPoolExecutor() as pool:
        first = pool.submit(start_scan, client, account)
        assert paused.reached.wait(PATIENCE_SECONDS)
        paused.reached.clear()

        other = pool.submit(start_scan, somebody_else, account)
        assert paused.reached.wait(PATIENCE_SECONDS)

        refused = start_scan(client, neighbor)
        paused.released.set()

        assert refused.status_code == 429
        assert int(refused.headers["Retry-After"]) > 0
        assert first.result(PATIENCE_SECONDS).status_code == 201
        assert other.result(PATIENCE_SECONDS).status_code == 201

    assert start_scan(client, neighbor).status_code == 201


def test_scan_that_meets_an_outage_gives_its_slot_back(
    monkeypatch: pytest.MonkeyPatch,
    client: TestClient,
    account: dict[str,
                  str],
    target: FakeTarget,
) -> None:
    monkeypatch.setattr(settings, "SCANNER_MAX_CONCURRENT_SCANS", 1)
    target.handler = answer(401)
    gone = OperationalError("COMMIT", {}, Exception("server closed the connection"))

    with monkeypatch.context() as outage:
        outage.setattr(Session, "commit", fail(gone))
        assert start_scan(client, account).json() == {"detail": DATABASE_IS_AWAY}

    assert len(running_scans) == 0
    assert start_scan(client, account).status_code == 201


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


HALF_OF_A_PAIR = "\ud800"
REPLACED = "\N{REPLACEMENT CHARACTER}"
UNUSABLE_TEXT = {
    "NUL in a header": (
        "rate_limit",
        answer(200,
               **{"X-RateLimit-Limit": "10\0"}),
        f"a limit of 10{REPLACED}",
    ),
    "half of a surrogate pair in UTF-7": (
        "sqli",
        answer(
            200,
            "You have an error in your SQL syntax near +2AA-",
            **{"Content-Type": "text/html; charset=utf-7"},
        ),
        f"SQL syntax near {REPLACED}",
    ),
}


@pytest.mark.parametrize(
    ("test_name",
     "handler",
     "kept"),
    UNUSABLE_TEXT.values(),
    ids = UNUSABLE_TEXT.keys(),
)
def test_text_of_a_target_can_always_be_stored_and_sent(
    client: TestClient,
    account: dict[str,
                  str],
    target: FakeTarget,
    test_name: str,
    handler: Handler,
    kept: str,
) -> None:
    target.handler = handler

    scan = client.post("/scans/", headers = account, json = scan_request(test_name))

    assert scan.status_code == 201
    assert kept in scan.text
    assert client.get("/scans/", headers = account).json() == [scan.json()]
    with SessionLocal() as db:
        stored = db.query(StoredResult).one()
        assert kept in stored.details + str(stored.evidence_json)


def test_scan_that_was_stored_with_unusable_text_can_be_read(
    client: TestClient,
    account: dict[str,
                  str],
    target: FakeTarget,
) -> None:
    target.handler = answer(401)
    start_scan(client, account)
    with SessionLocal() as db:
        stored = db.query(StoredResult).one()
        stored.evidence_json = {"excerpt": ["\0", {HALF_OF_A_PAIR: HALF_OF_A_PAIR}, 1]}
        stored.recommendations_json = [HALF_OF_A_PAIR]
        db.commit()

    scans = client.get("/scans/", headers = account).json()

    result = scans[0]["test_results"][0]
    assert result["evidence_json"] == {"excerpt": [REPLACED, {REPLACED: REPLACED}, 1]}
    assert result["recommendations_json"] == [REPLACED]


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


@pytest.mark.parametrize(
    "change",
    [
        {
            "target_url": f"http://target.test/{HALF_OF_A_PAIR}"
        },
        {
            "tests_to_run": [HALF_OF_A_PAIR]
        },
        {
            "max_requests": float("nan")
        },
    ],
    ids = ["address",
           "test",
           "limit"],
)
def test_request_with_a_value_that_no_answer_can_hold_is_refused(
    client: TestClient,
    account: dict[str,
                  str],
    target: FakeTarget,
    change: dict[str,
                 Any],
) -> None:
    response = client.post(
        "/scans/",
        headers = account | {"Content-Type": "application/json"},
        content = json.dumps(scan_request("auth",
                                          **change)),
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
