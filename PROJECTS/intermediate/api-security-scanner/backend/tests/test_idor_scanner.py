"""
©AngelaMos | 2026
test_idor_scanner.py

Tests for the IDOR scanner

The target is an API for orders that names one ID in its answers. The tests
check that other objects are requested from the collection of that order,
also when the URL already names it, and what lost requests do to the verdict.

Tests:
  IDORScanner - where other objects are looked for
  IDORScanner - one lost request, and no answer at all

Connects to:
  idor_scanner.py - the scanner under test
  fake_target.py - handlers, and the requests that arrived
  conftest.py - target
"""

import pytest
import requests

from scanners import IDORScanner, ScanInconclusiveError
from schemas.test_result_schemas import TestResultCreate as ScanResult
from tests.fake_target import Answer, FakeTarget, SentRequest


ORDER_UUID = "3f0c1a52-1111-4222-8333-444455556666"


def scan(url: str) -> ScanResult:
    """
    Run the IDOR test against a URL
    """
    return IDORScanner(url, "token").scan()


@pytest.mark.parametrize(
    "url",
    [
        "http://target.test/api/orders",
        "http://target.test/api/orders/",
        "http://target.test/api/orders/1041",
        "http://target.test/api/orders/1041?expand=items",
    ],
)
def test_objects_are_requested_from_their_collection(
    target: FakeTarget,
    url: str,
) -> None:
    def handler(request: SentRequest) -> Answer:
        if request.path == "/api/orders/9999":
            return 200, {}, '{"id": 9999}'
        if request.path.rstrip("/") in {"/api/orders", "/api/orders/1041"}:
            return 200, {}, '{"id": 1041}'
        return 404, {}, "{}"

    target.handler = handler
    result = scan(url)

    assert result.status == "vulnerable"
    assert [item["id"]
            for item in result.evidence_json["unauthorized_access"]] == [9999]


def test_siblings_of_a_uuid_object_are_requested(target: FakeTarget) -> None:
    def handler(request: SentRequest) -> Answer:
        found = request.path.endswith(ORDER_UUID)
        return 200 if found else 404, {}, f'{{"id": "{ORDER_UUID}"}}'

    target.handler = handler
    scan(f"http://target.test/api/orders/{ORDER_UUID}")

    assert "/api/orders/admin" in {request.path for request in target.sent}


def test_no_answer_to_any_object_request_gets_no_verdict(target: FakeTarget) -> None:
    def handler(request: SentRequest) -> Answer:
        if request.path != "/api/orders":
            raise requests.ConnectionError("Connection reset by peer")
        return 200, {}, '[{"id": 1041}]'

    target.handler = handler

    with pytest.raises(ScanInconclusiveError):
        scan("http://target.test/api/orders")


def test_single_lost_request_does_not_void_the_test(target: FakeTarget) -> None:
    def handler(request: SentRequest) -> Answer:
        if request.path.endswith("/-1"):
            raise requests.ConnectionError("Connection reset by peer")
        if request.path == "/api/orders":
            return 200, {}, '[{"id": 1041}]'
        return 403, {}, "{}"

    target.handler = handler

    assert scan("http://target.test/api/orders").status == "safe"
