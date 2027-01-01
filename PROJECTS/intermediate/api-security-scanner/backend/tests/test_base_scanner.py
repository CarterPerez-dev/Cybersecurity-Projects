"""
©AngelaMos | 2026
test_base_scanner.py

Tests for what all scanners have in common

The limits on time and requests are checked with each of the four scanners.
Probe is a scanner without a test of its own, for everything else. The target
is a fake one, test_time_limit.py has real servers that trickle.

Tests:
  build_url() - paths and parameters below the target
  make_request() - redirects, retries, and a 429
  BaseScanner - limits on time, requests, and the size of an answer, and the
    one charset that is not used

Connects to:
  base_scanner.py - the class under test
  fake_target.py, conftest.py - target and clock
"""

from contextlib import suppress

import pytest
import requests

from config import settings
from scanners import (
    AuthScanner,
    BaseScanner,
    IDORScanner,
    RateLimitScanner,
    ScanInconclusiveError,
    SQLiScanner,
)
from scanners.base_scanner import READ_CHUNK_BYTES
from schemas.test_result_schemas import TestResultCreate as ScanResult
from tests.fake_target import (
    Answer,
    Clock,
    FakeTarget,
    Handler,
    SentRequest,
    answer,
    fail,
)


SCANNERS = [RateLimitScanner, AuthScanner, SQLiScanner, IDORScanner]
TIME_LIMIT = settings.SCANNER_MAX_SECONDS_PER_TEST
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJtZSJ9.c2lnbmF0dXJl"


class Probe(BaseScanner):
    """
    Scanner without a test of its own
    """
    def scan(self) -> ScanResult:
        """
        Never called
        """
        raise NotImplementedError


class TestBuildUrl:
    """
    Request URLs derived from the target URL
    """
    @pytest.mark.parametrize(
        ("target_url",
         "endpoint",
         "expected"),
        [
            ("http://t.test/api/users",
             "/",
             "http://t.test/api/users"),
            ("http://t.test/api/users/",
             "/",
             "http://t.test/api/users/"),
            ("http://t.test/api/users",
             "/42",
             "http://t.test/api/users/42"),
            ("http://t.test/api/users/",
             "/42",
             "http://t.test/api/users/42"),
            ("http://t.test/",
             "/42",
             "http://t.test/42"),
            (
                "http://t.test/find?sort=asc",
                "/?dummy=1",
                "http://t.test/find?sort=asc&dummy=1"
            ),
        ],
    )
    def test_endpoint_is_added_to_the_target_path(
        self,
        target_url: str,
        endpoint: str,
        expected: str,
    ) -> None:
        assert Probe(target_url).build_url(endpoint) == expected

    def test_params_replace_only_their_namesakes(self) -> None:
        scanner = Probe("http://t.test/find?user=7&sort=a%2Fb&flag")

        url = scanner.build_url("/", {"user": "' OR 1=1#"})

        assert url == "http://t.test/find?sort=a%2Fb&flag&user=%27%20OR%201%3D1%23"


@pytest.mark.parametrize("scanner_class", SCANNERS)
@pytest.mark.parametrize(
    "body",
    ['[{"id": 1041}]',
     '[{"id": "3f0c1a52-1111-4222-8333-444455556666"}]']
)
def test_every_request_stays_below_the_target_path(
    target: FakeTarget,
    scanner_class: type[BaseScanner],
    body: str,
) -> None:
    def handler(request: SentRequest) -> Answer:
        status = 200 if "Authorization" in request.headers else 401
        return status, {}, body

    target.handler = handler
    scanner_class("http://target.test/api/v1/users", JWT).scan()

    strays = [
        request.url
        for request in target.sent
        if not request.path.startswith("/api/v1/users")
    ]
    assert len(target.sent) > 1
    assert not strays


@pytest.mark.parametrize("scanner_class", SCANNERS)
def test_silent_target_ends_a_test_at_its_time_limit(
    clock: Clock,
    target: FakeTarget,
    scanner_class: type[BaseScanner],
) -> None:
    target.handler = target.hang
    started = clock.now

    with pytest.raises((ScanInconclusiveError, requests.RequestException)):
        scanner_class("http://target.test/").scan()

    assert clock.now - started <= TIME_LIMIT


@pytest.mark.parametrize("scanner_class", SCANNERS)
def test_slow_redirects_do_not_outlast_the_time_limit(
    clock: Clock,
    target: FakeTarget,
    scanner_class: type[BaseScanner],
) -> None:
    def handler(request: SentRequest) -> Answer:
        if len(target.sent) > 4:
            return target.hang(request)
        clock.sleep(9)
        return 302, {"Location": f"/{len(target.sent)}"}, ""

    target.handler = handler
    started = clock.now

    with pytest.raises(ScanInconclusiveError, match = "limit of 40 seconds"):
        scanner_class("http://target.test/", JWT).scan()

    assert clock.now - started <= TIME_LIMIT


def answer_after_two_redirects(request: SentRequest) -> Answer:
    """
    Send a request twice around the block before it is served
    """
    steps = int(request.params.get("steps", 0))
    if steps < 2:
        return 307, {"Location": f"?steps={steps + 1}"}, ""
    return 200, {}, '[{"id": 1041}]'


@pytest.mark.parametrize("scanner_class", SCANNERS)
@pytest.mark.parametrize("handler", [answer(200), answer_after_two_redirects])
@pytest.mark.parametrize("limit", [1, 10])
def test_request_limit_is_never_exceeded(
    clock: Clock,
    target: FakeTarget,
    scanner_class: type[BaseScanner],
    handler: Handler,
    limit: int,
) -> None:
    target.handler = handler
    started = clock.now

    with suppress(ScanInconclusiveError):
        scanner_class("http://target.test/", JWT, max_requests = limit).scan()

    assert len(target.sent) <= limit
    assert clock.now - started <= TIME_LIMIT


@pytest.mark.parametrize(
    ("target_url",
     "location",
     "served"),
    [
        ("http://target.test/open",
         "/open/",
         True),
        ("http://target.test/open",
         "https://target.test/open",
         True),
        ("http://target.test/open?page=2",
         "/open?page=2&cookies=1",
         True),
        ("http://target.test/admin",
         "/login",
         False),
        ("http://target.test/?page=admin",
         "/?page=login",
         False),
        ("http://target.test/",
         "http://login.test/",
         False),
        ("http://target.test/",
         "http://target.test:8080/",
         False),
    ],
)
def test_redirect_to_another_address_is_no_answer_of_the_target(
    target: FakeTarget,
    target_url: str,
    location: str,
    served: bool,
) -> None:
    def handler(request: SentRequest) -> Answer:
        if request.url == target_url:
            return 302, {"Location": location}, ""
        return 200, {}, "{}"

    target.handler = handler
    response = Probe(target_url).make_request("GET", "/")

    assert response.status_code == 200
    assert Probe.is_success(response) is served


class TestTemporaryFailures:
    """
    Answers and errors that may go away by themselves
    """
    def test_server_error_is_retried(self, target: FakeTarget) -> None:
        statuses = iter([502, 503, 200])
        target.handler = lambda _: (next(statuses), {}, "{}")

        assert Probe("http://target.test/").make_request("GET", "/").status_code == 200

    def test_server_error_is_the_answer_to_a_probe(self, target: FakeTarget) -> None:
        target.handler = answer(500)

        response = Probe("http://target.test/").make_request("GET", "/", retry = False)

        assert response.status_code == 500
        assert len(target.sent) == 1

    def test_lost_connection_is_retried_a_few_times(self, target: FakeTarget) -> None:
        target.handler = fail(requests.ConnectionError("Connection reset by peer"))

        with pytest.raises(requests.ConnectionError):
            Probe("http://target.test/").make_request("GET", "/")

        assert len(target.sent) == settings.DEFAULT_RETRY_COUNT + 1

    def test_short_rate_limit_is_waited_out(
        self,
        clock: Clock,
        target: FakeTarget,
    ) -> None:
        answers = iter([(429, {"Retry-After": "3"}, ""), (200, {}, "{}")])
        target.handler = lambda _: next(answers)
        started = clock.now

        assert Probe("http://target.test/").make_request("GET", "/").status_code == 200
        assert clock.now - started > 3

    @pytest.mark.parametrize(
        "retry_after",
        ["31536000",
         "Wed, 21 Oct 2026 07:28:00 GMT",
         ""]
    )
    def test_long_rate_limit_ends_the_test(
        self,
        clock: Clock,
        target: FakeTarget,
        retry_after: str,
    ) -> None:
        target.handler = answer(429, **{"Retry-After": retry_after})
        started = clock.now

        with pytest.raises(ScanInconclusiveError, match = "rate limited"):
            Probe("http://target.test/").make_request("GET", "/")

        assert clock.now - started < TIME_LIMIT


def test_response_body_is_not_read_beyond_the_size_limit(
    monkeypatch: pytest.MonkeyPatch,
    target: FakeTarget,
) -> None:
    monkeypatch.setattr(settings, "SCANNER_MAX_RESPONSE_BYTES", 1000)
    target.handler = answer(200, "x" * 5_000_000)

    response = Probe("http://target.test/").make_request("GET", "/")

    assert response.text == "x" * 1000
    assert response.raw.tell() <= READ_CHUNK_BYTES


@pytest.mark.parametrize(
    ("charset",
     "text"),
    [
        ("iso-8859-1",
         "caf\u00c3\u00a9-9a"),
        ("unknown",
         "caf\u00e9-9a"),
        ("punycode",
         "caf\u00e9-9a"),
        ("PUNYCODE",
         "caf\u00e9-9a"),
    ],
)
def test_answer_is_read_in_the_charset_it_names_unless_that_can_take_minutes(
    target: FakeTarget,
    charset: str,
    text: str,
) -> None:
    content_type = {"Content-Type": f"text/html; charset={charset}"}
    target.handler = answer(200, "caf\u00e9-9a", **content_type)

    response = Probe("http://target.test/").make_request("GET", "/")

    assert response.text == text
