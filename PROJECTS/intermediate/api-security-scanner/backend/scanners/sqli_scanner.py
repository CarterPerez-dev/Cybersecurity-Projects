"""
©AngelaMos | 2025
sqli_scanner.py

SQL injection vulnerability scanner

Tests error based, boolean based, and time based blind SQLi

They run in this order, and the first finding ends the test. All payloads go
into one parameter of the URL, so a clean result says nothing about the
others. If some got no answer and the rest found nothing, the test ends
without a verdict.

Key exports:
  SQLiScanner - the test behind TestType.SQLI

Connects to:
  base_scanner.py - BaseScanner sends the requests and times the target
  payloads.py - SQLiPayloads has the payloads and the database errors
  scan_service.py - runs the scanner
"""

import statistics
from collections.abc import Iterator
from typing import Any
from urllib.parse import parse_qsl, urlsplit

import requests

from config import settings
from core.enums import (
    ScanStatus,
    Severity,
    TestType,
)
from schemas.test_result_schemas import TestResultCreate

from .payloads import SQLiPayloads
from .base_scanner import BaseScanner, ScanInconclusiveError


DEFAULT_PARAMETER = "id"


class SQLiScanner(BaseScanner):
    """
    Tests for SQL injection vulnerabilities

    Detects:
    - Error-based SQLi (database error messages)
    - Boolean-based blind SQLi (response differences)
    - Time-based blind SQLi (response timing analysis)

    Uses payloads covering MySQL, PostgreSQL, MSSQL, Oracle. They go into the
    first query parameter of the target URL, or into "id" if it has none
    """

    dropped_payloads = 0

    def scan(self) -> TestResultCreate:
        """
        Execute SQL injection tests

        Returns:
            TestResultCreate: Scan result with findings

        Raises:
            ScanInconclusiveError: If payloads got lost and none of the
                others revealed an injection
        """
        normal = self.get_successful_response()

        error_based_test = self._test_error_based_sqli()
        if error_based_test["vulnerable"]:
            return self._create_vulnerable_result(
                details =
                f"Error-based SQL injection detected: {error_based_test['database_type']}",
                evidence = error_based_test,
                severity = Severity.CRITICAL,
                recommendations = [
                    "Use parameterized queries (prepared statements)",
                    "Never concatenate user input into SQL queries",
                    "Implement input validation and sanitization",
                    "Disable detailed error messages in production",
                    "Use ORM frameworks with proper escaping",
                ],
            )

        boolean_based_test = self._test_boolean_based_sqli(normal)
        if boolean_based_test["vulnerable"]:
            return self._create_vulnerable_result(
                details = "Boolean-based blind SQL injection detected",
                evidence = boolean_based_test,
                severity = Severity.CRITICAL,
                recommendations = [
                    "Use parameterized queries for all database operations",
                    "Implement proper input validation",
                    "Avoid exposing different responses for true/false conditions",
                ],
            )

        time_based_test = self._test_time_based_sqli()
        if time_based_test["vulnerable"]:
            return self._create_vulnerable_result(
                details =
                f"Time-based blind SQL injection detected: {time_based_test['database_type']}",
                evidence = time_based_test,
                severity = Severity.CRITICAL,
                recommendations = [
                    "Use parameterized queries exclusively",
                    "Implement strict input validation",
                    "Monitor for unusual response time patterns",
                ],
            )

        if self.dropped_payloads:
            raise ScanInconclusiveError(
                f"No answer to {self.dropped_payloads} of the payloads, "
                "something in front of the target may filter them"
            )

        return TestResultCreate(
            test_name = TestType.SQLI,
            status = ScanStatus.SAFE,
            severity = Severity.INFO,
            details =
            f"No SQL injection vulnerabilities detected in parameter '{self.parameter}'",
            evidence_json = {
                "parameter": self.parameter,
                "error_based_test": error_based_test,
                "boolean_based_test": boolean_based_test,
                "time_based_test": time_based_test,
            },
            recommendations_json = [
                "Continue using parameterized queries",
                "Regularly update security testing",
            ],
        )

    @property
    def parameter(self) -> str:
        """
        Query parameter that receives the payloads

        Returns:
            str: Name of the parameter
        """
        query = parse_qsl(urlsplit(self.target_url).query, keep_blank_values = True)
        return query[0][0] if query else DEFAULT_PARAMETER

    def _send_payload(self, payload: str, **kwargs: Any) -> requests.Response:
        """
        Request the target with a payload in the tested parameter

        A server error can be the sign of an injection and is not retried.

        Args:
            payload: Value for the parameter
            **kwargs: Additional arguments passed to make_request

        Returns:
            requests.Response: HTTP response object
        """
        return self.make_request(
            "GET",
            "/",
            params = {self.parameter: payload},
            retry = False,
            **kwargs,
        )

    def _answers_to(
        self,
        payloads: list[str],
    ) -> Iterator[tuple[str,
                        requests.Response]]:
        """
        Send payloads one by one and count those that get no answer

        Args:
            payloads: Values for the parameter

        Yields:
            tuple[str, requests.Response]: Payload and the response to it
        """
        for payload in payloads:
            try:
                yield payload, self._send_payload(payload)
            except requests.RequestException:
                self.dropped_payloads += 1

    def _test_error_based_sqli(self) -> dict[str, Any]:
        """
        Test for error based SQL injection

        Detects database errors in responses indicating SQLi vulnerability

        Returns:
            dict[str, Any]: Error-based SQLi test results
        """
        error_signatures = SQLiPayloads.get_error_signatures()

        basic_payloads = SQLiPayloads.BASIC_AUTHENTICATION_BYPASS

        for payload, response in self._answers_to(basic_payloads):
            response_text_lower = response.text.lower()

            for db_type, signatures in error_signatures.items():
                for signature in signatures:
                    if signature in response_text_lower:
                        return {
                            "vulnerable": True,
                            "parameter": self.parameter,
                            "database_type": db_type,
                            "payload": payload,
                            "status_code": response.status_code,
                            "error_signature": signature,
                            "response_excerpt": response.text[: 500],
                        }

        return {
            "vulnerable": False,
            "payloads_tested": len(basic_payloads),
            "description": "No database errors detected",
        }

    def _test_boolean_based_sqli(self, normal: requests.Response) -> dict[str, Any]:
        """
        Test for boolean based blind SQL injection

        Compares responses from true vs false conditions to detect SQLi

        Args:
            normal: Response of the target without a payload

        Returns:
            dict[str, Any]: Boolean based SQLi test results
        """
        boolean_payloads = SQLiPayloads.BOOLEAN_BASED_BLIND
        true_payloads = [
            p for p in boolean_payloads if "AND '1'='1" in p or "AND 1=1" in p
        ]
        false_payloads = [
            p for p in boolean_payloads
            if "AND '1'='2" in p or "AND 1=2" in p or "AND 1=0" in p
        ]

        true_lengths = [len(r.text) for _, r in self._answers_to(true_payloads)]
        false_lengths = [len(r.text) for _, r in self._answers_to(false_payloads)]

        if not true_lengths or not false_lengths:
            return {
                "vulnerable": False,
                "description": "Payloads got no answer to compare",
            }

        avg_true = statistics.mean(true_lengths)
        avg_false = statistics.mean(false_lengths)

        length_diff = abs(avg_true - avg_false)

        if length_diff > 100 and avg_true != avg_false:
            return {
                "vulnerable": True,
                "parameter": self.parameter,
                "baseline_length": len(normal.text),
                "true_condition_avg_length": avg_true,
                "false_condition_avg_length": avg_false,
                "length_difference": length_diff,
                "confidence": "HIGH" if length_diff > 500 else "MEDIUM",
            }

        return {
            "vulnerable": False,
            "description": "No boolean-based SQLi detected",
            "length_difference": length_diff,
        }

    def _test_time_based_sqli(self, delay_seconds: int = 5) -> dict[str, Any]:
        """
        Test for time based blind SQL injection

        Uses baseline timing comparison with statistical analysis
        for false positive reduction

        Args:
            delay_seconds: Delay that is written in the payloads

        Returns:
            dict[str, Any]: Time-based SQLi test results
        """
        baseline_mean, baseline_stdev = self.get_baseline_timing("/")

        threshold = baseline_mean + (3 * baseline_stdev)
        expected_delay_time = baseline_mean + delay_seconds

        all_time_payloads = SQLiPayloads.TIME_BASED_BLIND

        delay_payloads = {
            "mysql": [p for p in all_time_payloads if "SLEEP" in p],
            "postgres": [p for p in all_time_payloads if "pg_sleep" in p],
            "mssql": [p for p in all_time_payloads if "WAITFOR" in p],
        }

        for db_type, payloads in delay_payloads.items():
            for payload in payloads:
                delay_times = self._measure_delays(
                    payload,
                    delay_seconds,
                    needed = expected_delay_time - 1,
                )

                if delay_times:
                    avg_delay = statistics.mean(delay_times)
                    confidence = "HIGH" if avg_delay >= expected_delay_time else "MEDIUM"

                    return {
                        "vulnerable": True,
                        "parameter": self.parameter,
                        "database_type": db_type,
                        "payload": payload,
                        "baseline_time": f"{baseline_mean:.3f}s",
                        "response_time": f"{avg_delay:.3f}s",
                        "expected_delay": f"{expected_delay_time:.3f}s",
                        "confidence": confidence,
                        "individual_times": [f"{t:.3f}s" for t in delay_times],
                    }

        return {
            "vulnerable": False,
            "baseline_time": f"{baseline_mean:.3f}s",
            "threshold": f"{threshold:.3f}s",
            "description": "No time-based SQLi detected",
        }

    def _measure_delays(
        self,
        payload: str,
        delay_seconds: int,
        needed: float,
    ) -> list[float]:
        """
        Check that the answer is slow because of the time a payload injects

        Sends the payload, the same one with a delay of zero, and the payload
        again. Only a database that runs it answers slow, fast, slow. A slow
        target and a filter that swallows payloads treat all three alike.

        Args:
            payload: Value for the parameter
            delay_seconds: Delay the payload injects
            needed: Seconds an answer takes at least if the delay worked

        Returns:
            list[float]: Times of both delayed answers, empty without a proof
        """
        without_delay = payload.replace(str(delay_seconds), "0")
        timeout = settings.SCANNER_CONNECTION_TIMEOUT + delay_seconds

        try:
            first = self._time_answer(payload, timeout)
            if first < needed or self._time_answer(without_delay, timeout) >= needed:
                return []
            second = self._time_answer(payload, timeout)
        except requests.RequestException:
            self.dropped_payloads += 1
            return []

        return [first, second] if second >= needed else []

    def _time_answer(self, payload: str, timeout: float) -> float:
        """
        Measure how long the target takes to answer a payload

        A read timeout is a long delay or a payload that something swallowed.
        It counts as dropped, so without a proof there is no clean verdict.

        Args:
            payload: Value for the parameter
            timeout: Seconds to wait for an answer

        Returns:
            float: Seconds until the answer, the timeout if none arrived

        Raises:
            requests.RequestException: If the payload got lost on the way
        """
        try:
            response = self._send_payload(payload, timeout = timeout)
        except requests.ReadTimeout:
            self.dropped_payloads += 1
            return timeout

        return getattr(response, "request_time", 0.0)

    def _create_vulnerable_result(
        self,
        details: str,
        evidence: dict[str,
                       Any],
        severity: Severity = Severity.CRITICAL,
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
            test_name = TestType.SQLI,
            status = ScanStatus.VULNERABLE,
            severity = severity,
            details = details,
            evidence_json = evidence,
            recommendations_json = recommendations or [],
        )
