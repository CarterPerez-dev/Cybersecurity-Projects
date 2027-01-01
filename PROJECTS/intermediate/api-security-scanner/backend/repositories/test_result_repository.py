"""
ⒸAngelaMos | 2025
test_result_repository.py

TestResult repository for database operations

ScanService calls create_test_result() with commit=False, so that a scan and
its results are stored in one transaction. Results are read and deleted
together with their scan, through ScanRepository.

Key exports:
  TestResultRepository - creates results

Connects to:
  TestResult.py - the model
  enums.py - types of the arguments
  scan_service.py - stores the outcome of every test
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from core.enums import (
    ScanStatus,
    Severity,
    TestType,
)
from models.TestResult import TestResult


class TestResultRepository:
    """
    Repository for TestResult database operations
    """
    @staticmethod
    def create_test_result(
        db: Session,
        scan_id: int,
        *,
        test_name: TestType,
        status: ScanStatus,
        severity: Severity,
        details: str,
        evidence_json: dict[str,
                            Any],
        recommendations_json: list[str],
        commit: bool = True,
    ) -> TestResult:
        """
        Create a new test result

        Args:
            db: Database session
            scan_id: Scan ID this result belongs to
            test_name: Type of security test
            status: Test status (vulnerable, safe, error)
            severity: Vulnerability severity
            details: Detailed description
            evidence_json: Evidence data as JSON
            recommendations_json: List of recommendations
            commit: Whether to commit the transaction

        Returns:
            TestResult: Created test result instance
        """
        test_result = TestResult(
            scan_id = scan_id,
            test_name = test_name,
            status = status,
            severity = severity,
            details = details,
            evidence_json = evidence_json,
            recommendations_json = recommendations_json,
        )
        db.add(test_result)
        if commit:
            db.commit()
            db.refresh(test_result)
        return test_result
