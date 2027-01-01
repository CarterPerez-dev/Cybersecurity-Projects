"""
ⒸAngelaMos | 2025
test_result_schemas.py

TestResult model API validation and serialization

TestResultCreate is what every scan() returns. TestResultResponse has the
same fields and adds what comes with storing them: two IDs and a time. The
docstring of TestResultResponse is shown in the API documentation at /docs.

Key exports:
  TestResultCreate - outcome of a test, before it is stored
  TestResultResponse - the stored outcome, as the API sends it

Connects to:
  base_scanner.py - scan() has to return a TestResultCreate
  scan_service.py - stores them, and builds one itself if a test fails
  scan_schemas.py - ScanResponse lists TestResultResponse
  enums.py - types of test_name, status, and severity
"""

from typing import Any
from datetime import datetime
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
)

from core.enums import (
    ScanStatus,
    Severity,
    TestType,
)


class TestResultCreate(BaseModel):
    """
    Schema for creating a new test result (used by scanners)
    """

    test_name: TestType
    status: ScanStatus
    severity: Severity
    details: str
    evidence_json: dict[str, Any] = Field(default_factory = dict)
    recommendations_json: list[str] = Field(default_factory = list)


class TestResultResponse(BaseModel):
    """
    Schema for individual test result in API responses
    """

    model_config = ConfigDict(from_attributes = True)

    id: int
    scan_id: int
    test_name: TestType
    status: ScanStatus
    severity: Severity
    details: str
    evidence_json: dict[str, Any]
    recommendations_json: list[str]
    created_at: datetime

    @property
    def is_vulnerable(self) -> bool:
        """
        Check if result indicates a vulnerability
        """
        return self.status == ScanStatus.VULNERABLE

    @property
    def is_high_severity(self) -> bool:
        """
        Check if vulnerability is high severity
        """
        return self.severity == Severity.HIGH
