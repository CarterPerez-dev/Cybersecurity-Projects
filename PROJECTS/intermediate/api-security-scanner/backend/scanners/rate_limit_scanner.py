"""
©AngelaMos | 2025
rate_limit_scanner.py

Rate limiting detection and bypass testing scanner

OWASP API4:2023

Sends requests back to back until one is refused with a 429, then tries
disguised ones while the limiter refuses the plain ones. If no limit shows,
it takes MIN_BURST requests to call that a finding. The test uses up what the
target allows, which is why ScanService runs it last.

Key exports:
  RateLimitScanner - the test behind TestType.RATE_LIMIT
  BypassTechnique - a header or a spelling of the URL to try

Connects to:
  base_scanner.py - send_once(), make_request() would wait after a 429
  payloads.py - RateLimitBypassPayloads has the headers and spellings
"""

from __future__ import annotations

import re
import random
from contextlib import suppress
from typing import Any, NamedTuple

import requests

from core.enums import (
    ScanStatus,
    Severity,
    TestType,
)
from schemas.test_result_schemas import TestResultCreate

from .base_scanner import BaseScanner, ScanInconclusiveError
from .payloads import RateLimitBypassPayloads


UNTESTABLE_STATUS_CODES = (404, 405, 410)
MIN_BURST = 20
ROUND_SIZE = 4
BYPASS_ROUNDS = 4


class BypassTechnique(NamedTuple):
    """
    One way to get requests past a limiter
    """

    method: str
    label: str
    endpoint: str
    spoofed_header: str | None


class RateLimitScanner(BaseScanner):
    """
    Rate limiting and bypass vulnerabilities tests
    """
    def scan(self) -> TestResultCreate:
        """
        Execute rate limiting tests

        Returns:
            TestResultCreate: Scan result with findings
        """
        normal = self.make_request("GET", "/")

        if normal.status_code in UNTESTABLE_STATUS_CODES or normal.status_code >= 500:
            raise ScanInconclusiveError(
                f"Target answered HTTP {normal.status_code}, nothing was tested"
            )

        rate_limit_info = self._detect_rate_limiting(normal)
        enforcement = rate_limit_info["enforcement_status"]
        limit = rate_limit_info["limit_threshold"]
        sent = rate_limit_info["requests_sent"]
        burst = f"{sent} requests in {rate_limit_info['seconds']}s"

        if enforcement == "NONE":
            return self._create_vulnerable_result(
                details = f"No rate limit reached: {burst} were all answered with "
                f"HTTP {normal.status_code} and without rate limit headers",
                evidence = rate_limit_info,
                severity = Severity.MEDIUM,
                recommendations = [
                    "Check whether a higher limit is in place, this test stops early",
                    "Implement rate limiting to prevent abuse and DoS attacks",
                    "Use standard rate limit headers (X-RateLimit-Limit, X-RateLimit-Remaining)",
                    "Return 429 Too Many Requests when limits are exceeded",
                    "Include Retry-After header with 429 responses",
                ],
            )

        if enforcement == "HEADERS_ONLY":
            announced = f"a limit of {limit}" if limit else "rate limits"
            return self._create_vulnerable_result(
                details = f"Target announces {announced} but answered {burst} "
                "without refusing one",
                evidence = rate_limit_info,
                severity = Severity.MEDIUM,
                recommendations = [
                    "Enforce rate limits with 429 responses when thresholds are exceeded",
                    "Rate limit headers without enforcement provide false security",
                ],
            )

        if enforcement == "NOT_REACHED":
            return self._create_safe_result(
                details = f"Target announces a limit of {limit}, "
                f"which {burst} did not reach",
                evidence = rate_limit_info,
                recommendations = [
                    "Verify with a load test that the announced limit is enforced",
                ],
            )

        bypass_results = self._test_bypass_techniques(normal)
        evidence = {
            "rate_limit_info": rate_limit_info,
            "bypass_details": bypass_results,
        }

        if bypass_results["bypass_successful"]:
            bypass = f"{bypass_results['bypass_method']} ({bypass_results['technique']})"
            return self._create_vulnerable_result(
                details = f"Rate limiting bypassed using: {bypass}",
                evidence = evidence,
                severity = Severity.HIGH,
                recommendations = [
                    f"Fix bypass vulnerability: {bypass}",
                    "Do not trust client-provided IP headers (X-Forwarded-For, X-Real-IP)",
                    "Implement rate limiting at multiple layers (IP, user, API key)",
                    "Validate and sanitize all client-provided headers",
                ],
            )

        return self._create_safe_result(
            details = f"Rate limit enforced after {sent - 1} requests, "
            f"{len(bypass_results['techniques_tested'])} of "
            f"{bypass_results['techniques_known']} bypass techniques tested "
            "without success",
            evidence = evidence,
            recommendations = [
                "Rate limiting is properly configured",
                "Continue monitoring for new bypass techniques",
            ],
        )

    def _detect_rate_limiting(self, normal: requests.Response) -> dict[str, Any]:
        """
        Send requests back to back until the target stops answering normally

        The burst also ends when the test runs out of requests or time, the
        result then tells how far it got.

        Args:
            normal: Response of the target before the burst

        Returns:
            dict[str, Any]: Rate limiting detection results

        Raises:
            ScanInconclusiveError: If the burst does not show how it is limited
        """
        response = normal
        requests_sent = 1
        headers = self._find_rate_limit_headers(normal)
        burst_started = self.elapsed

        with suppress(ScanInconclusiveError):
            while response.status_code == normal.status_code:
                response = self.send_once("GET", "/")
                requests_sent += 1
                headers |= self._find_rate_limit_headers(response)

        seconds = round(self.elapsed - burst_started, 1)
        limit_threshold = headers.get("limit", {}).get("value")

        if response.status_code == 429:
            enforcement_status = "ACTIVE"
        elif response.status_code != normal.status_code:
            raise ScanInconclusiveError(
                f"Target changed from HTTP {normal.status_code} to HTTP "
                f"{response.status_code} after {requests_sent - 1} requests, "
                "only a 429 is a clear sign of a rate limit"
            )
        elif headers:
            announced = re.match(r"\d+", limit_threshold or "")
            out_of_reach = announced and int(announced.group()) >= requests_sent
            enforcement_status = "NOT_REACHED" if out_of_reach else "HEADERS_ONLY"
        elif requests_sent >= MIN_BURST:
            enforcement_status = "NONE"
        else:
            raise ScanInconclusiveError(
                f"{requests_sent} requests in {seconds}s reached no rate limit, "
                f"it takes at least {MIN_BURST} to call it absent"
            )

        return {
            "rate_limit_detected": enforcement_status != "NONE",
            "rate_limit_headers": headers,
            "limit_threshold": limit_threshold,
            "reset_window": headers.get("reset",
                                        {}).get("value"),
            "enforcement_status": enforcement_status,
            "requests_sent": requests_sent,
            "seconds": seconds,
        }

    def _find_rate_limit_headers(
        self,
        response: requests.Response,
    ) -> dict[str,
              dict[str,
                   str]]:
        """
        Collect the rate limit headers of a response

        Args:
            response: HTTP response object

        Returns:
            dict[str, dict[str, str]]: Header name and value for each header type
        """
        patterns = RateLimitBypassPayloads.get_header_patterns()

        return {
            header_type: {
                "header_name": name.lower(),
                "value": value,
            }
            for header_type, pattern in patterns.items()
            for name, value in response.headers.items()
            if re.search(pattern, name, re.IGNORECASE)
        }

    def _test_bypass_techniques(self, normal: requests.Response) -> dict[str, Any]:
        """
        Test common rate limit bypass techniques while the limiter refuses

        Based on HackTricks and OWASP:
        - IP header spoofing (X-Forwarded-For, X-Real-IP, etc.)
        - Other spellings of the endpoint

        Ends early if the test runs out of requests or time, or if the target
        hangs up. That the limiter works is known by then.

        Args:
            normal: Response of the target before it was limited

        Returns:
            dict[str, Any]: Bypass test results
        """
        techniques = self._list_bypass_techniques()
        results: dict[str,
                      Any] = {
                          "bypass_successful": False,
                          "bypass_method": None,
                          "technique": None,
                          "techniques_tested": [],
                          "techniques_known": len(techniques),
                      }

        with suppress(ScanInconclusiveError, requests.RequestException):
            for technique in techniques:
                works = self._test_technique(technique, normal)
                results["techniques_tested"].append(technique.label)

                if works:
                    results["bypass_successful"] = True
                    results["bypass_method"] = technique.method
                    results["technique"] = technique.label
                    break

        return results

    def _list_bypass_techniques(self) -> list[BypassTechnique]:
        """
        List the techniques that lead to a request of their own

        Requests normalizes URLs, which turns some spellings of the endpoint
        into the same one.

        Returns:
            list[BypassTechnique]: Techniques to test
        """
        endpoints: dict[str, str] = {}

        for endpoint in ["/", *RateLimitBypassPayloads.get_endpoint_variations()]:
            request = requests.Request("GET", self.build_url(endpoint)).prepare()
            endpoints.setdefault(str(request.url), endpoint)

        spoofing = [
            BypassTechnique("IP Header Spoofing",
                            name,
                            "/",
                            name)
            for name in RateLimitBypassPayloads.get_bypass_headers()
        ]
        variations = [
            BypassTechnique("Endpoint Variation",
                            url,
                            endpoint,
                            None)
            for url, endpoint in endpoints.items()
            if endpoint != "/"
        ]

        return spoofing + variations

    def _test_technique(
        self,
        technique: BypassTechnique,
        normal: requests.Response,
    ) -> bool:
        """
        Check if a technique gets requests past a limiter that refuses

        Limiters let single requests through again as time passes, so a
        served request alone proves nothing. Each round therefore hides one
        disguised request at a random position among three plain ones, and
        counts if it is the only one served. Without an effect the chance of
        that is 1 in 4 at most, and less than 1 in 250 for all four rounds.

        Args:
            technique: Technique to test
            normal: Response of the target before it was limited

        Returns:
            bool: True if the technique works
        """
        if not self._gets_through(technique, normal):
            return False

        rounds_won = 0

        while rounds_won < BYPASS_ROUNDS:
            disguised = random.randrange(ROUND_SIZE)
            refused = 0

            for position in range(ROUND_SIZE):
                if position != disguised:
                    refused += self.send_once("GET", "/").status_code == 429
                elif not self._gets_through(technique, normal):
                    return False

            rounds_won += refused == ROUND_SIZE - 1

        return True

    def _gets_through(
        self,
        technique: BypassTechnique,
        normal: requests.Response,
    ) -> bool:
        """
        Send one disguised request and check if the target answers normally

        Every spoofed address is new. All are from the documentation range
        203.0.113.0/24 (RFC 5737), which belongs to nobody. The content type
        tells the target apart from an error or fallback page that is served
        with the same status.

        Args:
            technique: Technique to use
            normal: Response of the target before it was limited

        Returns:
            bool: True if status and content type are the normal ones
        """
        headers = {}

        if technique.spoofed_header:
            address = f"203.0.113.{self.request_count % 254 + 1}"
            headers[technique.spoofed_header] = address

        response = self.send_once("GET", technique.endpoint, headers = headers)
        content_type = response.headers.get("Content-Type")

        if content_type != normal.headers.get("Content-Type"):
            return False

        return response.status_code == normal.status_code

    def _create_safe_result(
        self,
        details: str,
        evidence: dict[str,
                       Any],
        recommendations: list[str],
    ) -> TestResultCreate:
        """
        Create a scan result without a finding

        Args:
            details: What was tested and what it showed
            evidence: Evidence dictionary
            recommendations: List of recommendations

        Returns:
            TestResultCreate: Safe result
        """
        return TestResultCreate(
            test_name = TestType.RATE_LIMIT,
            status = ScanStatus.SAFE,
            severity = Severity.INFO,
            details = details,
            evidence_json = evidence,
            recommendations_json = recommendations,
        )

    def _create_vulnerable_result(
        self,
        details: str,
        evidence: dict[str,
                       Any],
        severity: Severity = Severity.HIGH,
        recommendations: list[str] | None = None,
    ) -> TestResultCreate:
        """
        Create a vulnerable scan result

        Args:
            details: Vulnerability description
            evidence: Evidence dictionary
            severity: Vulnerability severity
            recommendations: List of remediation recommendations

        Returns:
            TestResultCreate: Vulnerable result
        """
        return TestResultCreate(
            test_name = TestType.RATE_LIMIT,
            status = ScanStatus.VULNERABLE,
            severity = severity,
            details = details,
            evidence_json = evidence,
            recommendations_json = recommendations or [],
        )
