"""
©AngelaMos | 2025
idor_scanner.py

IDOR/BOLA vulnerability scanner

Based on OWASP API1:2023 - Broken Object Level Authorization

Collects the IDs in an answer of the target, then asks for a fixed list of
IDs, which includes their neighbors only by chance. One answered with status
200 is a finding, and so are consecutive numbers as the first two IDs. Without
an ID in the answer there is nothing to try, and the result is "safe".

Key exports:
  IDORScanner - the test behind TestType.IDOR

Connects to:
  base_scanner.py - BaseScanner sends the requests
  payloads.py - IDORPayloads has the IDs to try
  scan_service.py - runs the scanner
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote, urlsplit, urlunsplit

import requests

from core.enums import ScanStatus, Severity, TestType
from schemas.test_result_schemas import TestResultCreate
from .base_scanner import BaseScanner, ScanInconclusiveError
from .payloads import IDORPayloads


class IDORScanner(BaseScanner):
    """
    Tests for Insecure Direct Object Reference (IDOR) vulnerabilities

    Also known as Broken Object Level Authorization (BOLA).
    Ranked #1 in OWASP API Security Top 10 2023.

    Detects:
    - Sequential IDs
    - Guessable string IDs in place of UUIDs
    - Missing authorization checks on object access

    Maps to OWASP API Security Top 10 2023: API1:2023
    """
    def scan(self) -> TestResultCreate:
        """
        Execute IDOR/BOLA tests

        Returns:
            TestResultCreate: Scan result with findings
        """
        extracted_ids = self._extract_ids_from_response()
        self._step_up_to_collection(extracted_ids)

        id_enumeration_test = self._test_id_enumeration(extracted_ids)

        if id_enumeration_test["vulnerable"]:
            return self._create_vulnerable_result(
                details =
                f"IDOR vulnerability detected: {id_enumeration_test['vulnerability_type']}",
                evidence = id_enumeration_test,
                severity = Severity.HIGH,
                recommendations = [
                    "Implement proper authorization checks for all object access",
                    "Verify user owns/has permission to access requested resource",
                    "Use UUIDs instead of sequential IDs (but still check authorization)",
                    "Implement access control lists (ACLs) or role-based access control (RBAC)",
                    "Log and monitor unauthorized access attempts",
                ],
            )

        predictable_id_test = self._test_predictable_id_patterns(extracted_ids)

        if predictable_id_test["vulnerable"]:
            return self._create_vulnerable_result(
                details = "Predictable ID patterns detected enabling enumeration",
                evidence = predictable_id_test,
                severity = Severity.MEDIUM,
                recommendations = [
                    "Use non-sequential, non-predictable identifiers (UUIDs)",
                    "Implement rate limiting on ID-based endpoints",
                    "Add authorization checks regardless of ID format",
                ],
            )

        return TestResultCreate(
            test_name = TestType.IDOR,
            status = ScanStatus.SAFE,
            severity = Severity.INFO,
            details = "No IDOR/BOLA vulnerabilities detected",
            evidence_json = {
                "id_enumeration_test": id_enumeration_test,
                "predictable_id_test": predictable_id_test,
            },
            recommendations_json = [
                "Authorization checks appear to be in place",
                "Continue monitoring for authorization bypasses",
            ],
        )

    def _step_up_to_collection(self, extracted_ids: list[Any]) -> None:
        """
        Make the parent path the target if the URL names a single object

        Other objects are siblings of that object and not below it.

        Args:
            extracted_ids: List of IDs extracted from responses
        """
        target = urlsplit(self.target_url)
        parent, _, last_segment = target.path.rstrip("/").rpartition("/")

        if last_segment.lower() in {str(id_val).lower() for id_val in extracted_ids}:
            self.target_url = urlunsplit(target._replace(path = f"{parent}/"))

    def _test_id_enumeration(self, extracted_ids: list[Any]) -> dict[str, Any]:
        """
        Test for ID enumeration vulnerabilities

        Attempts to access resources with IDs from a fixed list to detect
        missing authorization checks.

        Args:
            extracted_ids: List of IDs extracted from responses

        Returns:
            dict[str, Any]: ID enumeration test results
        """
        if not extracted_ids:
            return {
                "vulnerable": False,
                "description": "No IDs found in endpoint responses",
            }

        numeric_test = self._test_numeric_id_manipulation(extracted_ids)
        if numeric_test["vulnerable"]:
            return numeric_test

        string_test = self._test_string_id_manipulation(extracted_ids)
        if string_test["vulnerable"]:
            return string_test

        return {
            "vulnerable": False,
            "ids_tested": len(extracted_ids),
            "description": "ID enumeration not possible or blocked",
        }

    def _extract_ids_from_response(self) -> list[Any]:
        """
        Extract potential IDs from API response

        Looks for UUIDs, and for numbers in fields named "id".

        Returns:
            list[Any]: List of extracted IDs

        Raises:
            ScanInconclusiveError: If the target does not serve the request
        """
        response_text = self.get_successful_response().text

        uuid_pattern = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
        uuids = re.findall(uuid_pattern, response_text, re.IGNORECASE)

        numeric_id_pattern = r'"id"\s*:\s*(\d+)'
        numeric_ids = re.findall(numeric_id_pattern, response_text)

        return [*uuids, *map(int, numeric_ids)]

    def _request_objects(self, object_ids: list[Any]) -> list[dict[str, Any]]:
        """
        Request objects by ID and collect those the target serves

        Args:
            object_ids: IDs to put below the target, one path segment each

        Returns:
            list[dict[str, Any]]: Objects answered with status 200

        Raises:
            ScanInconclusiveError: If none of the requests got an answer
        """
        accessible = []
        unanswered = 0

        for object_id in object_ids:
            try:
                response = self.make_request(
                    "GET",
                    f"/{quote(str(object_id), safe = '%')}",
                    retry = False,
                )
            except requests.RequestException:
                unanswered += 1
                continue

            if response.status_code == 200:
                accessible.append(
                    {
                        "id": object_id,
                        "status_code": response.status_code,
                        "response_length": len(response.text),
                    }
                )

        if unanswered == len(object_ids):
            raise ScanInconclusiveError("Target answered no request for an object")

        return accessible

    def _test_numeric_id_manipulation(self, extracted_ids: list[Any]) -> dict[str, Any]:
        """
        Test numeric ID manipulation for IDOR

        Args:
            extracted_ids: List of IDs extracted from responses

        Returns:
            dict[str, Any]: Numeric ID manipulation test results
        """
        numeric_ids = [id_val for id_val in extracted_ids if isinstance(id_val, int)]

        if not numeric_ids:
            return {
                "vulnerable": False,
                "description": "No numeric IDs to test",
            }

        test_ids = [
            test_id for test_id in IDORPayloads.NUMERIC_ID_MANIPULATIONS
            if test_id not in numeric_ids
        ]

        accessible_unauthorized = self._request_objects(test_ids)

        if accessible_unauthorized:
            return {
                "vulnerable": True,
                "vulnerability_type": "Numeric ID Enumeration",
                "base_id": numeric_ids[0],
                "unauthorized_access": accessible_unauthorized,
                "count": len(accessible_unauthorized),
            }

        return {
            "vulnerable": False,
            "numeric_ids_tested": len(test_ids),
        }

    def _test_string_id_manipulation(self, extracted_ids: list[Any]) -> dict[str, Any]:
        """
        Test string/UUID ID manipulation for IDOR

        Args:
            extracted_ids: List of IDs extracted from responses

        Returns:
            dict[str, Any]: String ID manipulation test results
        """
        string_ids = [id_val for id_val in extracted_ids if isinstance(id_val, str)]

        if not string_ids:
            return {
                "vulnerable": False,
                "description": "No string IDs to test",
            }

        test_ids = IDORPayloads.STRING_ID_MANIPULATIONS

        accessible_unauthorized = self._request_objects(test_ids)

        if accessible_unauthorized:
            return {
                "vulnerable": True,
                "vulnerability_type": "String ID Manipulation",
                "unauthorized_access": accessible_unauthorized,
                "count": len(accessible_unauthorized),
            }

        return {
            "vulnerable": False,
            "string_ids_tested": len(test_ids),
        }

    def _test_predictable_id_patterns(self, extracted_ids: list[Any]) -> dict[str, Any]:
        """
        Test if IDs follow predictable patterns

        Predictable IDs (sequential, timestamps) enable enumeration attacks.

        Args:
            extracted_ids: List of IDs extracted from responses

        Returns:
            dict[str, Any]: Predictable ID pattern test results
        """
        numeric_ids = [id_val for id_val in extracted_ids if isinstance(id_val, int)]

        if len(numeric_ids) >= 2 and abs(numeric_ids[1] - numeric_ids[0]) == 1:
            return {
                "vulnerable": True,
                "pattern_type": "Sequential IDs",
                "id_difference": 1,
                "example_ids": numeric_ids[: 3],
            }

        return {
            "vulnerable": False,
            "description": "No predictable ID patterns detected",
        }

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
            test_name = TestType.IDOR,
            status = ScanStatus.VULNERABLE,
            severity = severity,
            details = details,
            evidence_json = evidence,
            recommendations_json = recommendations or [],
        )
