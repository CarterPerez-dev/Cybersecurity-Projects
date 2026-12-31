"""
ⒸAngelaMos | 2025
enums.py

Enum definitions for the application for type safety

The API uses the values, the database the names: "rate_limit" in JSON is
RATE_LIMIT in the table. PostgreSQL keeps the names as types of its own, and
create_all() never changes a type that exists. A new member needs an ALTER
TYPE in every old database, and a line in the frontend's constants.ts.

Key exports:
  ScanStatus, Severity - outcome of a test, and how bad a finding is
  TestType - the tests that a scan can run

Connects to:
  TestResult.py - has a column for each of the three
  scan_service.py - scanner_mapping names the scanner of every TestType
  scan_schemas.py, test_result_schemas.py - fields of the API
"""

from enum import StrEnum


class ScanStatus(StrEnum):
    """
    Enum for scan result status
    """

    VULNERABLE = "vulnerable"
    SAFE = "safe"
    ERROR = "error"


class Severity(StrEnum):
    """
    Enum for vulnerability severity levels
    """

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class TestType(StrEnum):
    """
    Enum for available security test types
    """

    RATE_LIMIT = "rate_limit"
    AUTH = "auth"
    SQLI = "sqli"
    IDOR = "idor"
