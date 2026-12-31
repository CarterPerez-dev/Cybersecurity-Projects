"""
©AngelaMos | 2026
test_sqli_scanner.py

Tests for the SQL injection scanner

The target reacts to a payload like a database or a firewall would, with an
error, a delay, or silence. A payload that vanished must count neither as a
delay nor as a clean result. Delays run on the fake clock.

Tests:
  SQLiScanner - errors and delays, also behind a filter
  SQLiScanner - slow answers that are no proof
  parameter - which part of the URL the payloads go into

Connects to:
  sqli_scanner.py - the scanner under test
  fake_target.py - FakeTarget and Clock
  conftest.py - target and clock
"""

import pytest
import requests

from scanners import ScanInconclusiveError, SQLiScanner
from schemas.test_result_schemas import TestResultCreate as ScanResult
from tests.fake_target import Answer, Clock, FakeTarget, SentRequest


MYSQL_ERROR = "You have an error in your SQL syntax; check the manual"


def scan(url: str = "http://target.test/api/users") -> ScanResult:
    """
    Run the SQL injection test against a URL
    """
    return SQLiScanner(url, max_requests = 50).scan()


def test_injection_below_the_site_root_is_found(target: FakeTarget) -> None:
    def handler(request: SentRequest) -> Answer:
        if request.path == "/api/users" and "'" in request.params.get("id", ""):
            return 500, {}, MYSQL_ERROR
        return 200, {}, "{}"

    target.handler = handler

    assert scan().status == "vulnerable"


def test_payloads_go_into_the_parameter_of_the_url(target: FakeTarget) -> None:
    def handler(request: SentRequest) -> Answer:
        if "'" in request.params["user"]:
            return 500, {}, MYSQL_ERROR
        return 200, {}, "{}"

    target.handler = handler
    result = scan("http://target.test/find?user=7&sort=asc")

    assert result.status == "vulnerable"
    assert all(request.params["sort"] == "asc" for request in target.sent)


def test_payloads_arrive_as_written(target: FakeTarget) -> None:
    result = scan()

    received = {request.params.get("id") for request in target.sent}
    assert result.status == "safe"
    assert {"' OR 1=1#", "admin'/*", "' OR '1'='1"} <= received


@pytest.mark.usefixtures("target")
def test_clean_verdict_names_the_tested_parameter() -> None:
    assert "'user'" in scan("http://target.test/find?user=7&sort=asc").details


def test_dropped_payloads_are_neither_a_delay_nor_a_clean_verdict(
    target: FakeTarget,
) -> None:
    def handler(request: SentRequest) -> Answer:
        if "'" in request.params.get("id", ""):
            raise requests.ConnectionError("Connection reset by peer")
        return 200, {}, "{}"

    target.handler = handler

    with pytest.raises(ScanInconclusiveError, match = "No answer to"):
        scan()


def test_injection_behind_a_filter_is_still_found(target: FakeTarget) -> None:
    def handler(request: SentRequest) -> Answer:
        payload = request.params.get("id", "")
        if " OR " in payload:
            raise requests.ConnectionError("Connection reset by peer")
        if "'" in payload:
            return 500, {}, MYSQL_ERROR
        return 200, {}, "{}"

    target.handler = handler

    assert scan().status == "vulnerable"


@pytest.mark.parametrize("answers_in_time", [True, False])
def test_repeated_delay_is_reported(
    clock: Clock,
    target: FakeTarget,
    answers_in_time: bool,
) -> None:
    def handler(request: SentRequest) -> Answer:
        if "WAITFOR DELAY '0:0:5'" in request.params.get("id", ""):
            if not answers_in_time:
                return target.hang(request)
            clock.sleep(5)
        return 200, {}, "{}"

    target.handler = handler
    result = scan()

    assert result.status == "vulnerable"
    assert result.evidence_json["database_type"] == "mssql"


def test_swallowed_payloads_are_neither_a_delay_nor_a_clean_verdict(
    target: FakeTarget,
) -> None:
    def handler(request: SentRequest) -> Answer:
        if "OR SLEEP" in request.params.get("id", ""):
            return target.hang(request)
        return 200, {}, "{}"

    target.handler = handler

    with pytest.raises(ScanInconclusiveError, match = "No answer to"):
        scan()


def test_slow_answers_that_ignore_the_injected_time_are_not_a_delay(
    clock: Clock,
    target: FakeTarget,
) -> None:
    def handler(request: SentRequest) -> Answer:
        if "OR SLEEP" in request.params.get("id", ""):
            clock.sleep(5)
        return 200, {}, "{}"

    target.handler = handler

    assert scan().status == "safe"


def test_single_slow_answer_is_not_a_delay(clock: Clock, target: FakeTarget) -> None:
    slow = iter([5.0])

    def handler(request: SentRequest) -> Answer:
        if "SLEEP" in request.params.get("id", ""):
            clock.sleep(next(slow, 0))
        return 200, {}, "{}"

    target.handler = handler

    assert scan().status == "safe"


def test_hidden_server_errors_do_not_slow_the_scan_down(
    clock: Clock,
    target: FakeTarget,
) -> None:
    def handler(request: SentRequest) -> Answer:
        broken = "'" in request.params.get("id", "")
        return 500 if broken else 200, {}, "{}"

    target.handler = handler
    started = clock.now
    scan()

    assert clock.now - started < 20
