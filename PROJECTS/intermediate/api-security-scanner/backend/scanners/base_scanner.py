"""
©AngelaMos | 2025
base_scanner.py

Base scanner class with common HTTP logic and evidence collection

Every request passes LimitedAdapter, also each step of a redirect. It counts
them, cuts the timeout to what the test has left, and refuses internal
addresses unless they are allowed. make_request() adds spacing, retries, and
waiting after a 429. No scanner calls collect_evidence() yet.

Key exports:
  BaseScanner - parent of the four scanners, each of them adds scan()
  ScanInconclusiveError - ends a test without a verdict

Connects to:
  egress.py - PUBLIC_POOLS, connections to public addresses only
  *_scanner.py - the four scanners inherit BaseScanner
  scan_service.py - runs scan() and turns errors into results
"""

from __future__ import annotations

import time
import random
import statistics
from collections.abc import Callable
from typing import Any
from urllib.parse import (
    parse_qsl,
    quote,
    unquote_plus,
    urlencode,
    urlsplit,
    urlunsplit,
)
from abc import ABC, abstractmethod

import requests
from requests.adapters import HTTPAdapter
from urllib3.exceptions import HTTPError

from config import settings
from schemas.test_result_schemas import TestResultCreate

from .egress import PUBLIC_POOLS


READ_CHUNK_BYTES = 65_536


class ScanInconclusiveError(Exception):
    """
    Raised when a test cannot reach a verdict

    ScanService stores it as a result with status "error", so a target that
    could not be tested does not pass for a safe one
    """


class LimitedAdapter(HTTPAdapter):
    """
    Applies the limits of a test to every request that leaves the session

    A redirect makes the session send more than one, and the target chooses
    how many
    """
    def __init__(self, claim_request: Callable[[float], float]) -> None:
        """
        Initialize adapter

        Args:
            claim_request: Takes the timeout of a request, returns the one to use
        """
        super().__init__()
        self.claim_request = claim_request

    def init_poolmanager(self, *args: Any, **kwargs: Any) -> None:
        """
        Take connections from pools that refuse internal addresses

        Args:
            *args: Arguments of HTTPAdapter.init_poolmanager
            **kwargs: Additional arguments of HTTPAdapter.init_poolmanager
        """
        super().init_poolmanager(*args, **kwargs)

        if not settings.SCANNER_ALLOW_PRIVATE_TARGETS:
            self.poolmanager.pool_classes_by_scheme = PUBLIC_POOLS

    def send(
        self,
        request: requests.PreparedRequest,
        *args: Any,
        **kwargs: Any,
    ) -> requests.Response:
        """
        Send a request if the test may still do so

        Args:
            request: Request to send
            *args: Additional arguments of HTTPAdapter.send
            **kwargs: Additional arguments of HTTPAdapter.send

        Returns:
            requests.Response: Response object

        Raises:
            ScanInconclusiveError: If a limit of the test is reached
        """
        kwargs["timeout"] = self.claim_request(kwargs["timeout"])
        return super().send(request, *args, **kwargs)


class BaseScanner(ABC):
    """
    Abstract base class for all security scanners

    Provides common HTTP functionality, request spacing, retry logic,
    evidence collection, and the limits on time and requests every test has
    to keep. Specific scanners inherit and implement scan()
    """
    def __init__(
        self,
        target_url: str,
        auth_token: str | None = None,
        max_requests: int | None = None,
    ):
        """
        Initialize scanner with target and configuration

        Args:
            target_url: URL of the endpoint to scan
            auth_token: Optional authentication token
            max_requests: Most requests the test may send (from settings if None)
        """
        self.target_url = target_url
        self.auth_token = auth_token
        self.max_requests = max_requests or settings.SCANNER_MAX_REQUESTS_PER_TEST
        self.session = self._create_session()
        self.started_at = time.monotonic()
        self.last_request_time = 0.0
        self.request_count = 0

    def _create_session(self) -> requests.Session:
        """
        Create persistent HTTP session with proper headers

        A proxy named in the environment looks up addresses on its own, where
        nothing checks them. It is only used if internal targets are allowed.

        Returns:
            requests.Session: Configured session object
        """
        session = requests.Session()
        session.trust_env = settings.SCANNER_ALLOW_PRIVATE_TARGETS

        session.headers.update(
            {
                "User-Agent": f"{settings.APP_NAME}/{settings.VERSION}",
                "Accept": "application/json",
            }
        )

        if self.auth_token:
            session.headers.update({"Authorization": f"Bearer {self.auth_token}"})

        session.hooks["response"].append(self._read_body)

        adapter = LimitedAdapter(self._claim_request)
        session.mount("http://", adapter)
        session.mount("https://", adapter)

        return session

    def _claim_request(self, timeout: float) -> float:
        """
        Count a request against the limits of the test

        Args:
            timeout: Seconds the request may wait for data

        Returns:
            float: Timeout that fits into the time the test has left

        Raises:
            ScanInconclusiveError: If the test may not send another request
        """
        if self.request_count >= self.max_requests:
            raise ScanInconclusiveError(
                f"Stopped at the limit of {self.max_requests} requests, "
                "before all checks ran"
            )

        timeout = min(timeout, self._require_time())
        self.request_count += 1
        self.last_request_time = time.monotonic()

        return timeout

    def _read_body(self, response: requests.Response, **_: Any) -> None:
        """
        Read a response body and check the size and time limits before every read

        Runs as a hook, which also covers every step of a redirect. A plain body
        that trickles in holds the test past its time limit by one timeout at
        most, because read1 returns as soon as data arrives. A compressed or
        chunked one can hold it for as long as the server keeps sending.

        Args:
            response: Response whose body has not been read yet
        """
        body = bytearray()

        try:
            while len(body) < settings.SCANNER_MAX_RESPONSE_BYTES:
                self._require_time()
                chunk = response.raw.read1(READ_CHUNK_BYTES, decode_content = True)
                if not chunk:
                    break
                body.extend(chunk)
        except HTTPError as e:
            raise requests.ConnectionError(e) from e
        finally:
            response.raw.close()

        setattr(
            response,
            "_content",
            bytes(body[: settings.SCANNER_MAX_RESPONSE_BYTES])
        )

    @property
    def elapsed(self) -> float:
        """
        Seconds since the test started
        """
        return time.monotonic() - self.started_at

    def _require_time(self, seconds: float = 0) -> float:
        """
        Make sure a step fits into the time limit of the test

        Args:
            seconds: Time the step takes at least

        Returns:
            float: Seconds left until the time limit

        Raises:
            ScanInconclusiveError: If the step does not fit
        """
        time_left = settings.SCANNER_MAX_SECONDS_PER_TEST - self.elapsed

        if time_left <= seconds:
            raise ScanInconclusiveError(
                f"Stopped at the limit of {settings.SCANNER_MAX_SECONDS_PER_TEST} "
                f"seconds after {self.request_count} requests, before all checks ran"
            )

        return time_left

    def _pause(self, seconds: float) -> None:
        """
        Sleep if that fits into the time limit of the test

        Args:
            seconds: Time to sleep
        """
        self._require_time(seconds)
        time.sleep(seconds)

    def _wait_before_request(self) -> None:
        """
        Implement request spacing to avoid overwhelming target

        Based on research: production-safe scanning requires spacing
        requests to avoid triggering rate limits or affecting service
        """
        interval = settings.SCANNER_REQUEST_INTERVAL_MS / 1000
        jitter = random.uniform(0, settings.DEFAULT_JITTER_MS / 1000)
        since_last_request = time.monotonic() - self.last_request_time

        self._pause(max(0.0, interval - since_last_request) + jitter)

    def _wait_for_rate_limit(self, response: requests.Response) -> None:
        """
        Wait as long as a 429 response asks for

        Args:
            response: Response with status 429

        Raises:
            ScanInconclusiveError: If the test has to end before that
        """
        retry_after = response.headers.get("Retry-After", "")

        if not retry_after.isdecimal() or int(retry_after) >= self._require_time():
            raise ScanInconclusiveError(
                f"Target rate limited the scan after {self.request_count} requests"
            )

        time.sleep(int(retry_after))

    def build_url(self, endpoint: str, params: dict[str, str] | None = None) -> str:
        """
        Build a request URL from the URL the user entered

        "/" is the target itself and "/42" a path below it. Params replace
        query parameters of the same name and leave the others as they are.

        Args:
            endpoint: Path below the target, may carry a query string
            params: Query parameters to set

        Returns:
            str: Absolute URL
        """
        params = params or {}
        target = urlsplit(self.target_url)
        suffix, _, extra_query = endpoint.partition("?")

        path = target.path
        if suffix != "/":
            path = path.rstrip("/") + suffix

        kept = [
            part for part in target.query.split("&")
            if unquote_plus(part.partition("=")[0]) not in params
        ]
        parts = [*kept, extra_query, urlencode(params, quote_via = quote)]
        query = "&".join(part for part in parts if part)

        return urlunsplit((target.scheme, target.netloc, path, query, ""))

    def send_once(
        self,
        method: str,
        endpoint: str,
        *,
        params: dict[str,
                     str] | None = None,
        timeout: float | None = None,
        **kwargs: Any,
    ) -> requests.Response:
        """
        Send one request without spacing and return whatever comes back

        Follows redirects, each of them counts as a request. Every call starts
        without cookies. A session the target opened for a valid token would
        let the forged ones after it in as well.

        Args:
            method: HTTP method (GET, POST, etc.)
            endpoint: Path below the target, "/" is the target itself
            params: Query parameters to set on the target
            timeout: Seconds to wait for data (SCANNER_CONNECTION_TIMEOUT)
            **kwargs: Additional arguments passed to requests

        Returns:
            requests.Response: Response object

        Raises:
            requests.RequestException: If no answer arrives
            ScanInconclusiveError: If a limit of the test is reached
        """
        self.session.cookies.clear()
        started = time.monotonic()

        try:
            response = self.session.request(
                method,
                self.build_url(endpoint,
                               params),
                timeout = timeout or settings.SCANNER_CONNECTION_TIMEOUT,
                **kwargs,
            )
        except requests.RequestException:
            self._require_time()
            raise

        setattr(response, "request_time", time.monotonic() - started)

        return response

    def make_request(
        self,
        method: str,
        endpoint: str,
        *,
        retry: bool = True,
        **kwargs: Any,
    ) -> requests.Response:
        """
        Make HTTP request with spacing, retry logic and rate limit handling

        Repeats a request with exponential backoff after a server error or a
        lost connection, and waits as long as a 429 response asks for.

        Args:
            method: HTTP method (GET, POST, etc.)
            endpoint: Path below the target, "/" is the target itself
            retry: Pass False if a server error is an answer to the probe
            **kwargs: Additional arguments passed to send_once

        Returns:
            requests.Response: Response object, never one with status 429

        Raises:
            requests.RequestException: If request fails after retries
            ScanInconclusiveError: If a limit of the test is reached
        """
        retries = settings.DEFAULT_RETRY_COUNT if retry else 0
        failures = 0

        while True:
            self._wait_before_request()

            try:
                response = self.send_once(method, endpoint, **kwargs)
            except (requests.Timeout, requests.ConnectionError):
                if failures == retries:
                    raise
            else:
                if response.status_code == 429:
                    self._wait_for_rate_limit(response)
                    continue
                if response.status_code < 500 or failures == retries:
                    return response

            self._pause(settings.DEFAULT_RETRY_BACKOFF**failures)
            failures += 1

    @staticmethod
    def is_redirected_away(response: requests.Response) -> bool:
        """
        Check if a redirect led to another address than the requested one

        A redirect that adds a slash, https or a parameter still leads to the
        target. A login page answers with 200 as well, but in its place.

        Args:
            response: HTTP response object

        Returns:
            bool: True if something other than the target answered
        """
        if not response.history:
            return False

        asked = urlsplit(response.history[0].url)
        answered = urlsplit(response.url)

        if (asked.scheme, answered.scheme) == ("http", "https"):
            same_server = asked.hostname == answered.hostname
        else:
            same_server = asked.netloc == answered.netloc

        same_path = asked.path.rstrip("/") == answered.path.rstrip("/")
        same_query = set(parse_qsl(asked.query)) <= set(parse_qsl(answered.query))

        return not (same_server and same_path and same_query)

    @classmethod
    def is_success(cls, response: requests.Response) -> bool:
        """
        Check if the target served a request

        Args:
            response: HTTP response object

        Returns:
            bool: True for a 2xx status from the target itself
        """
        return 200 <= response.status_code < 300 and not cls.is_redirected_away(
            response
        )

    @classmethod
    def describe_answer(cls, response: requests.Response) -> str:
        """
        Tell in a few words how the target reacted to a request

        Args:
            response: HTTP response object

        Returns:
            str: Beginning of a sentence
        """
        if cls.is_redirected_away(response):
            return f"Target redirected to {response.url}"

        return f"Target answered HTTP {response.status_code}"

    def get_successful_response(self) -> requests.Response:
        """
        Request the target itself and make sure there is something to test

        Returns:
            requests.Response: Response with a 2xx status

        Raises:
            ScanInconclusiveError: If the target does not serve the request
        """
        response = self.make_request("GET", "/")

        if not self.is_success(response):
            raise ScanInconclusiveError(
                f"{self.describe_answer(response)}, nothing was tested"
            )

        return response

    def get_baseline_timing(self,
                            endpoint: str,
                            samples: int | None = None) -> tuple[float,
                                                                 float]:
        """
        Establish baseline response time for an endpoint

        Critical for time-based detection (e.g., blind SQLi). Takes multiple
        samples and calculates mean and standard deviation.

        Args:
            endpoint: Endpoint to test
            samples: Number of samples to take (DEFAULT_BASELINE_SAMPLES)

        Returns:
            tuple[float, float]: (mean_time, stdev_time) in seconds
        """
        if samples is None:
            samples = settings.DEFAULT_BASELINE_SAMPLES

        times = []

        for _ in range(samples):
            response = self.make_request("GET", endpoint)
            times.append(getattr(response, "request_time", 0.0))

        return statistics.mean(times), statistics.stdev(times)

    def collect_evidence(
        self,
        response: requests.Response,
        payload: Any | None = None,
        **additional_data: Any,
    ) -> dict[str,
              Any]:
        """
        Collect evidence from test execution with sensitive data redaction

        Args:
            response: HTTP response object
            payload: Payload used in test
            **additional_data: Additional evidence data

        Returns:
            dict[str, Any]: Evidence dictionary
        """
        evidence = {
            "status_code": response.status_code,
            "response_time_ms": round(getattr(response,
                                              "request_time",
                                              0.0) * 1000,
                                      2),
            "response_length": len(response.text),
            "headers": self._redact_sensitive_headers(dict(response.headers)),
        }

        if payload is not None:
            evidence["payload"] = str(payload)

        evidence.update(additional_data)

        return evidence

    def _redact_sensitive_headers(self, headers: dict[str, str]) -> dict[str, str]:
        """
        Redact sensitive header values for evidence collection

        Args:
            headers: Original headers dictionary

        Returns:
            dict[str, str]: Headers with sensitive values redacted
        """
        sensitive_headers = [
            "authorization",
            "cookie",
            "x-api-key",
            "x-auth-token",
        ]

        redacted = {}
        for key, value in headers.items():
            if key.lower() in sensitive_headers:
                redacted[key] = "[REDACTED]"
            else:
                redacted[key] = value

        return redacted

    @abstractmethod
    def scan(self) -> TestResultCreate:
        """
        Execute the security scan

        Must be implemented by specific scanner classes.

        Returns:
            TestResultCreate: Result of the scan
        """
