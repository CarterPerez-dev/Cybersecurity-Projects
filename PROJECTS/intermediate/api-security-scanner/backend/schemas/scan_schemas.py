"""
ⒸAngelaMos | 2025
scan_schemas.py

Scan model API validation and serialization

ScanRequest decides what a user may ask for: max_requests can only lower the
limit from the settings, and a token has to fit into a header. The form of
the frontend repeats the numbers in validation.ts. The docstrings of both
classes are shown in the API documentation at /docs.

Key exports:
  ScanRequest - body of POST /scans/
  ScanResponse - a stored scan with its results

Connects to:
  scans.py, scan_service.py - take the first and return the second
  test_result_schemas.py - TestResultResponse for the results
  config.py, enums.py - limits and test types
"""

from __future__ import annotations

import re

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    HttpUrl,
    field_validator,
)
from datetime import datetime

from config import settings
from core.enums import TestType
from .test_result_schemas import TestResultResponse


PRINTABLE_ASCII = r"^[\x20-\x7e]*$"
BEARER_SCHEME = r"^bearer\s+"


class ScanRequest(BaseModel):
    """
    Schema for creating a new security scan
    """

    target_url: HttpUrl = Field(max_length = settings.URL_MAX_LENGTH)
    auth_token: str | None = Field(
        default = None,
        max_length = settings.AUTH_TOKEN_MAX_LENGTH,
        pattern = PRINTABLE_ASCII,
    )
    tests_to_run: list[TestType] = Field(min_length = 1)
    max_requests: int = Field(
        default = settings.SCANNER_MAX_REQUESTS_PER_TEST,
        ge = 1,
        le = settings.SCANNER_MAX_REQUESTS_PER_TEST,
    )

    @field_validator("auth_token")
    @classmethod
    def drop_bearer_scheme(cls, v: str | None) -> str | None:
        """
        Accept a token that was copied with its scheme, the scanners add their own
        """
        if v is None:
            return None

        return re.sub(BEARER_SCHEME, "", v.strip(), flags = re.IGNORECASE)

    @field_validator("tests_to_run")
    @classmethod
    def drop_repeated_tests(cls, v: list[TestType]) -> list[TestType]:
        """
        Run every test once, the time limit of a scan counts on it
        """
        return list(dict.fromkeys(v))


class ScanResponse(BaseModel):
    """
    Schema for scan data in API responses
    """

    model_config = ConfigDict(from_attributes = True)

    id: int
    user_id: int
    target_url: str
    scan_date: datetime
    created_at: datetime
    test_results: list[TestResultResponse] = []

    @property
    def total_tests(self) -> int:
        """
        Total number of tests run
        """
        return len(self.test_results)

    @property
    def vulnerabilities_found(self) -> int:
        """
        Number of vulnerabilities found
        """
        return sum(1 for r in self.test_results if r.status == "vulnerable")
