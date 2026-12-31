"""
©AngelaMos | 2025
auth_scanner.py

Authentication vulnerability scanner

OWASP API2:2023

Asks the target without a token, then tests the supplied JWT (weak secret,
"none" algorithm, missing signature), then sends values that are no token at
all. The first weakness ends the test. A redirect to a login page counts as a
refusal. Without a JWT the middle part is skipped.

Key exports:
  AuthScanner - the test behind TestType.AUTH

Connects to:
  base_scanner.py - BaseScanner sends the requests
  payloads.py - AuthPayloads has tokens, secrets, and login addresses
  scan_service.py - runs the scanner
"""

from __future__ import annotations

import base64
import hmac
import json
import re
from typing import Any

import requests

from core.enums import (
    ScanStatus,
    Severity,
    TestType,
)
from schemas.test_result_schemas import TestResultCreate

from .payloads import AuthPayloads
from .base_scanner import BaseScanner, ScanInconclusiveError


HMAC_DIGESTS = {
    "HS256": "sha256",
    "HS384": "sha384",
    "HS512": "sha512",
}


class AuthScanner(BaseScanner):
    """
    Tests for broken authentication vulnerabilities

    Detects:
    - Missing authentication on endpoints
    - Weak/invalid token acceptance
    - JWT vulnerabilities (none algorithm, unchecked signatures, weak secrets)

    Maps to OWASP API Security Top 10 2023: API2:2023
    """
    def scan(self) -> TestResultCreate:
        """
        Execute authentication tests

        Returns:
            TestResultCreate: Scan result with findings
        """
        missing_auth_test = self._test_missing_authentication()
        if missing_auth_test["vulnerable"]:
            return self._create_vulnerable_result(
                details = "Endpoint accessible without authentication",
                evidence = missing_auth_test,
                severity = Severity.HIGH,
                recommendations = [
                    "Require authentication for all sensitive endpoints",
                    "Implement proper authentication middleware",
                    "Return 401 Unauthorized for missing/invalid credentials",
                ],
            )

        jwt_test = self._test_jwt_vulnerabilities()
        if jwt_test["vulnerable"]:
            return self._create_vulnerable_result(
                details = f"JWT vulnerability: {jwt_test['vulnerability_type']}",
                evidence = jwt_test,
                severity = Severity.CRITICAL,
                recommendations = jwt_test["recommendations"],
            )

        invalid_token_test = self._test_invalid_token_handling()
        if invalid_token_test["vulnerable"]:
            return self._create_vulnerable_result(
                details = "Invalid tokens accepted by endpoint",
                evidence = invalid_token_test,
                severity = Severity.HIGH,
                recommendations = [
                    "Reject invalid/malformed tokens with 401 status",
                    "Validate token format, signature, and expiration",
                    "Log authentication failures for monitoring",
                ],
            )

        details = "Requests without a valid token are refused"
        if not self.auth_token:
            details += ". The JWT checks did not run, no token was supplied"

        return TestResultCreate(
            test_name = TestType.AUTH,
            status = ScanStatus.SAFE,
            severity = Severity.INFO,
            details = details,
            evidence_json = {
                "missing_auth_test": missing_auth_test,
                "jwt_test": jwt_test,
                "invalid_token_test": invalid_token_test,
            },
            recommendations_json = [
                "Authentication is properly configured",
                "Consider implementing additional security measures (2FA, refresh tokens)",
            ],
        )

    def _test_missing_authentication(self) -> dict[str, Any]:
        """
        Test if endpoint requires authentication

        Attempts to access endpoint without credentials.

        Returns:
            dict[str, Any]: Test results

        Raises:
            ScanInconclusiveError: If the answer shows neither open nor
                protected access
        """
        response = self.make_request("GET", "/", headers = {"Authorization": None})
        evidence = {
            "status_code": response.status_code,
            "answered_by": response.url,
            "response_length": len(response.text),
        }

        if self.is_success(response):
            return {
                "vulnerable": True,
                "description": "Endpoint accessible without authentication",
                **evidence,
            }

        if response.status_code in (401, 403) or self._is_login_page(response):
            return {
                "vulnerable": False,
                "description": "Endpoint properly requires authentication",
                **evidence,
            }

        raise ScanInconclusiveError(
            f"{self.describe_answer(response)} when asked without credentials, "
            "which shows neither open nor protected access"
        )

    def _is_login_page(self, response: requests.Response) -> bool:
        """
        Check if a redirect led to a page where users sign in

        Goes by the address. If the requested one looks like a login page
        too, the redirect proves nothing.

        Args:
            response: HTTP response object

        Returns:
            bool: True if the target sent the visitor to a login page
        """
        if not self.is_redirected_away(response):
            return False

        asked, answered = (
            re.search(
                AuthPayloads.LOGIN_ADDRESS_PATTERN,
                url.partition("?")[0],
                re.IGNORECASE,
            ) for url in (response.history[0].url, response.url)
        )
        return answered is not None and asked is None

    def _request_with_token(self, token: str) -> requests.Response:
        """
        Request the target with another token than the supplied one

        Args:
            token: Bearer token to send

        Returns:
            requests.Response: HTTP response object
        """
        return self.make_request(
            "GET",
            "/",
            headers = {"Authorization": f"Bearer {token}"},
            retry = False,
        )

    def _test_jwt_vulnerabilities(self) -> dict[str, Any]:
        """
        Test for common JWT vulnerabilities

        Tests:
        - Weak secret detection (common secrets)
        - None algorithm acceptance
        - Signature removal

        Returns:
            dict[str, Any]: JWT vulnerability test results

        Raises:
            ScanInconclusiveError: If the target refuses the token itself, its
                forged variants then prove nothing
        """
        if not self.auth_token or self.auth_token.count(".") != 2:
            return {
                "vulnerable": False,
                "description": "No valid JWT token provided",
            }

        response = self.make_request("GET", "/")

        if not self.is_success(response):
            raise ScanInconclusiveError(
                f"{self.describe_answer(response)} with the supplied token, "
                "the JWT checks need one it accepts"
            )

        for test in (
                self._test_weak_secret,
                self._test_none_algorithm,
                self._test_signature_removal,
        ):
            result = test()
            if result["vulnerable"]:
                return result

        return {
            "vulnerable": False,
            "tests_performed": ["weak_secret",
                                "none_algorithm",
                                "signature_removal"],
            "description": "No JWT vulnerabilities detected",
        }

    def _test_weak_secret(self) -> dict[str, Any]:
        """
        Test if the token is signed with a secret from a list of common ones

        Critical vulnerability: whoever knows the secret can sign a token for
        any user. Compares signatures and sends no request.

        Returns:
            dict[str, Any]: Weak secret test results
        """
        signed, _, signature = self.auth_token.rpartition(".")
        algorithm = self._read_algorithm(signed.partition(".")[0])

        if algorithm in HMAC_DIGESTS:
            for secret in AuthPayloads.WEAK_JWT_SECRETS:
                expected = hmac.digest(
                    secret.encode(),
                    signed.encode(),
                    HMAC_DIGESTS[algorithm],
                )

                if self._base64url_encode(expected) == signature:
                    return {
                        "vulnerable":
                        True,
                        "vulnerability_type":
                        "Weak Signing Secret",
                        "algorithm":
                        algorithm,
                        "secret":
                        secret,
                        "recommendations": [
                            "Replace the secret with a random one (openssl rand -hex 32)",
                            "Treat every token signed with the old secret as forged",
                            "Keep the new secret out of the source code",
                        ],
                    }

        return {
            "vulnerable": False,
            "description": "Token is not signed with a common secret",
        }

    def _test_none_algorithm(self) -> dict[str, Any]:
        """
        Test if server accepts JWT with 'none' algorithm

        Critical vulnerability: allows unsigned tokens to be accepted.

        Returns:
            dict[str, Any]: None algorithm test results
        """
        header, payload, signature = self.auth_token.split(".")

        none_variants = AuthPayloads.get_jwt_none_variants()

        for variant in none_variants:
            malicious_header = self._base64url_encode(
                json.dumps({
                    "alg": variant,
                    "typ": "JWT"
                }).encode()
            )

            malicious_token = f"{malicious_header}.{payload}."

            response = self._request_with_token(malicious_token)

            if self.is_success(response):
                return {
                    "vulnerable":
                    True,
                    "vulnerability_type":
                    "JWT None Algorithm",
                    "algorithm_variant":
                    variant,
                    "status_code":
                    response.status_code,
                    "recommendations": [
                        "Reject tokens with 'none' algorithm (all case variations)",
                        "Explicitly verify signature before accepting tokens",
                        "Use allowlist of accepted algorithms",
                    ],
                }

        return {
            "vulnerable": False,
            "description": "None algorithm properly rejected",
        }

    def _test_signature_removal(self) -> dict[str, Any]:
        """
        Test if server accepts JWT with signature removed

        Returns:
            dict[str, Any]: Signature removal test results
        """
        header, payload, signature = self.auth_token.split(".")

        malicious_token = f"{header}.{payload}."

        response = self._request_with_token(malicious_token)

        if self.is_success(response):
            return {
                "vulnerable":
                True,
                "vulnerability_type":
                "JWT Signature Not Verified",
                "status_code":
                response.status_code,
                "recommendations": [
                    "Require valid signature on all JWT tokens",
                    "Reject tokens with missing or invalid signatures",
                    "Implement proper JWT validation library",
                ],
            }

        return {
            "vulnerable": False,
            "description": "Signature removal properly rejected",
        }

    def _test_invalid_token_handling(self) -> dict[str, Any]:
        """
        Test how server handles invalid/malformed tokens

        Returns:
            dict[str, Any]: Invalid token handling test results

        Raises:
            ScanInconclusiveError: If the target answered none of the tokens
        """
        accepted_invalid = []
        tokens_tested = 0

        for invalid_token in AuthPayloads.INVALID_TOKEN_FORMATS:
            try:
                response = self._request_with_token(invalid_token)
            except requests.RequestException:
                continue

            tokens_tested += 1

            if self.is_success(response):
                accepted_invalid.append(
                    {
                        "token": invalid_token,
                        "status_code": response.status_code,
                    }
                )

        if not tokens_tested:
            raise ScanInconclusiveError(
                "Target answered no request with an invalid token"
            )

        if accepted_invalid:
            return {
                "vulnerable": True,
                "accepted_invalid_tokens": accepted_invalid,
                "count": len(accepted_invalid),
            }

        return {
            "vulnerable": False,
            "description": "Invalid tokens properly rejected",
            "tokens_tested": tokens_tested,
        }

    def _read_algorithm(self, header: str) -> str | None:
        """
        Read the algorithm that a JWT header names

        Args:
            header: First part of a token, which need not be a JWT

        Returns:
            str | None: Value of "alg", None if there is no such header
        """
        try:
            decoded = json.loads(
                base64.urlsafe_b64decode(header + "=" * (-len(header) % 4))
            )
        except ValueError:
            return None

        return decoded.get("alg") if isinstance(decoded, dict) else None

    def _base64url_encode(self, data: bytes) -> str:
        """
        Encode data to base64url format

        Args:
            data: Data to encode

        Returns:
            str: Base64url-encoded string
        """
        encoded = base64.urlsafe_b64encode(data).decode()
        return encoded.rstrip("=")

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
            test_name = TestType.AUTH,
            status = ScanStatus.VULNERABLE,
            severity = severity,
            details = details,
            evidence_json = evidence,
            recommendations_json = recommendations or [],
        )
