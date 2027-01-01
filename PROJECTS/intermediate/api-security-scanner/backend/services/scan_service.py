"""
©AngelaMos | 2025
scan_service.py

Coordinates scanners and saves results

run_scan() runs the tests within the request, one after the other, and stores
the scan with all results at the end. Every worker process counts its own
scans in running_scans. The scan of somebody else is answered with a 404, as
if it did not exist.

Key exports:
  ScanService - run, read, list, and delete the scans of a user
  occupy_slot() - turns scans away, of everybody or of a single client
  scanner_mapping - scanner class for each TestType

Connects to:
  scans.py - calls ScanService from every route
  scanners/ - one scanner for each test, their errors become results
  scan_repository.py, test_result_repository.py - store and load
  scan_schemas.py, test_result_schemas.py - requests, answers, and outcomes
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from threading import Lock

from sqlalchemy.orm import Session
from fastapi import HTTPException, status

from config import settings
from core.enums import ScanStatus, Severity, TestType
from repositories.scan_repository import ScanRepository
from repositories.test_result_repository import TestResultRepository

from scanners.base_scanner import BaseScanner
from scanners.auth_scanner import AuthScanner
from scanners.idor_scanner import IDORScanner
from scanners.sqli_scanner import SQLiScanner
from scanners.rate_limit_scanner import RateLimitScanner
from schemas.test_result_schemas import TestResultCreate
from schemas.scan_schemas import ScanRequest, ScanResponse


scanner_mapping: dict[TestType,
                      type[BaseScanner]] = {
                          TestType.RATE_LIMIT: RateLimitScanner,
                          TestType.AUTH: AuthScanner,
                          TestType.SQLI: SQLiScanner,
                          TestType.IDOR: IDORScanner,
                      }

running_scans: Counter[str] = Counter()
running_scans_lock = Lock()

SCAN_NOT_FOUND = "Scan not found"


@contextmanager
def occupy_slot(client: str) -> Iterator[None]:
    """
    Count a scan for as long as it runs

    Every scan occupies a thread, so only a limited number may run at the same
    time. A single client gets a part of them: with targets that are slow on
    purpose it could otherwise keep everybody else from scanning.

    Args:
        client: Address or network that the scan counts for
    """
    retry_after = {"Retry-After": str(settings.SCANNER_MAX_SECONDS_PER_TEST)}

    with running_scans_lock:
        if running_scans[client] >= settings.SCANNER_MAX_CONCURRENT_SCANS_PER_CLIENT:
            raise HTTPException(
                status_code = status.HTTP_429_TOO_MANY_REQUESTS,
                detail = "Scans from your address are still running, "
                "please wait for one of them to end",
                headers = retry_after,
            )
        if running_scans.total() >= settings.SCANNER_MAX_CONCURRENT_SCANS:
            raise HTTPException(
                status_code = status.HTTP_503_SERVICE_UNAVAILABLE,
                detail = "Too many scans are running, please try again in a minute",
                headers = retry_after,
            )
        running_scans[client] += 1

    try:
        yield
    finally:
        with running_scans_lock:
            running_scans[client] -= 1
            if not running_scans[client]:
                del running_scans[client]


class ScanService:
    """
    Orchestrates security scanning workflow
    """
    @staticmethod
    def run_scan(
        db: Session,
        user_id: int,
        scan_request: ScanRequest,
        client: str,
    ) -> ScanResponse:
        """
        Execute security scan with selected tests

        The tests run before anything is stored: a scan holds no database
        connection while it waits for its target, and one that is interrupted
        leaves no row without results behind.

        The rate limit test always comes last. It uses up what the target
        allows, and every test after it would only be turned away.

        Args:
            db: Database session
            user_id: User ID initiating the scan
            scan_request: Scan configuration and tests to run
            client: Address or network that the scan counts for while it runs

        Returns:
            ScanResponse: Scan results with all test outcomes
        """
        with occupy_slot(client):
            db.commit()
            started_at = datetime.now(UTC)
            tests = sorted(
                scan_request.tests_to_run,
                key = lambda test_type: test_type is TestType.RATE_LIMIT,
            )
            results = [
                ScanService._run_test(test_type,
                                      scan_request) for test_type in tests
            ]

        scan = ScanRepository.create_scan(
            db = db,
            user_id = user_id,
            target_url = str(scan_request.target_url),
            scan_date = started_at,
            commit = False,
        )
        db.flush()

        for result in results:
            TestResultRepository.create_test_result(
                db = db,
                scan_id = scan.id,
                test_name = result.test_name,
                status = result.status,
                severity = result.severity,
                details = result.details,
                evidence_json = result.evidence_json,
                recommendations_json = result.recommendations_json,
                commit = False,
            )

        db.commit()
        db.refresh(scan)

        return ScanResponse.model_validate(scan)

    @staticmethod
    def _run_test(test_type: TestType, scan_request: ScanRequest) -> TestResultCreate:
        """
        Run one test and store any failure as a result without a verdict

        Args:
            test_type: Test to run
            scan_request: Scan configuration

        Returns:
            TestResultCreate: Outcome of the test
        """
        try:
            scanner = scanner_mapping[test_type](
                target_url = str(scan_request.target_url),
                auth_token = scan_request.auth_token,
                max_requests = scan_request.max_requests,
            )

            with scanner.session:
                return scanner.scan()

        except Exception as e:
            return TestResultCreate(
                test_name = test_type,
                status = ScanStatus.ERROR,
                severity = Severity.INFO,
                details = f"No verdict: {str(e)}",
                evidence_json = {"error": str(e)},
                recommendations_json = [
                    "Check target URL is accessible",
                    "Verify authentication token if provided",
                ],
            )

    @staticmethod
    def get_scan_by_id(db: Session, scan_id: int, user_id: int) -> ScanResponse:
        """
        Get a scan of the user

        The scan of somebody else gets the same answer as one that does not
        exist. Two different ones would tell which IDs are in use.

        Args:
            db: Database session
            scan_id: Scan ID to retrieve
            user_id: User ID who asks for it

        Returns:
            ScanResponse: Scan data with results
        """
        scan = ScanRepository.get_by_id(db, scan_id, user_id)

        if not scan:
            raise HTTPException(
                status_code = status.HTTP_404_NOT_FOUND,
                detail = SCAN_NOT_FOUND,
            )

        return ScanResponse.model_validate(scan)

    @staticmethod
    def get_user_scans(
        db: Session,
        user_id: int,
        skip: int = 0,
        limit: int | None = None
    ) -> list[ScanResponse]:
        """
        Get all scans for a user with pagination

        Args:
            db: Database session
            user_id: User ID
            skip: Number of records to skip
            limit: Maximum number of records to return

        Returns:
            list[ScanResponse]: List of user's scans
        """
        scans = ScanRepository.get_by_user(
            db = db,
            user_id = user_id,
            skip = skip,
            limit = limit
        )

        return [ScanResponse.model_validate(scan) for scan in scans]

    @staticmethod
    def delete_scan(db: Session, scan_id: int, user_id: int) -> None:
        """
        Delete a scan of the user

        Args:
            db: Database session
            scan_id: Scan ID to delete
            user_id: User ID who asks for it
        """
        if not ScanRepository.delete(db, scan_id, user_id):
            raise HTTPException(
                status_code = status.HTTP_404_NOT_FOUND,
                detail = SCAN_NOT_FOUND,
            )
