"""
ⒸAngelaMos | 2025
test_result_schemas.py

TestResult model API validation and serialization

TestResultCreate is what every scan() returns. TestResultResponse has the same
fields and adds what comes with storing them: two IDs and a time. The
docstring of TestResultResponse is shown in the API documentation at /docs.

Both can hold words of the target, which may send anything. PostgreSQL refuses
a NUL in a text, and half of a surrogate pair cannot be written as UTF-8: one
of them in a single result, and no list with its scan can be sent. Storable
replaces both, before a result is stored and again when it is read.

Key exports:
  TestResultCreate - outcome of a test, before it is stored
  TestResultResponse - the stored outcome, as the API sends it

Connects to:
  base_scanner.py - scan() has to return a TestResultCreate
  scan_service.py - stores them, and builds one itself if a test fails
  scan_schemas.py - ScanResponse lists TestResultResponse
  enums.py - types of test_name, status, and severity
"""

import re
from typing import Annotated, Any, TypeVar
from datetime import datetime
from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
)

from core.enums import (
    ScanStatus,
    Severity,
    TestType,
)


UNSTORABLE_CHARACTERS = re.compile("[\0\ud800-\udfff]")


def make_storable(value: Any) -> Any:
    """
    Replace what PostgreSQL or UTF-8 refuses, in a text or in all texts inside
    """
    if isinstance(value, str):
        return UNSTORABLE_CHARACTERS.sub("\N{REPLACEMENT CHARACTER}", value)

    if isinstance(value, list):
        return [make_storable(item) for item in value]

    if isinstance(value, dict):
        return {make_storable(key): make_storable(item) for key, item in value.items()}

    return value


T = TypeVar("T")
Storable = Annotated[T, AfterValidator(make_storable)]


class TestResultCreate(BaseModel):
    """
    Schema for creating a new test result (used by scanners)
    """

    test_name: TestType
    status: ScanStatus
    severity: Severity
    details: Storable[str]
    evidence_json: Storable[dict[str, Any]] = Field(default_factory = dict)
    recommendations_json: Storable[list[str]] = Field(default_factory = list)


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
    details: Storable[str]
    evidence_json: Storable[dict[str, Any]]
    recommendations_json: Storable[list[str]]
    created_at: datetime
