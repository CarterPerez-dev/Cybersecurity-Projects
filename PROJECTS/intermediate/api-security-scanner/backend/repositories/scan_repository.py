"""
ⒸAngelaMos | 2025
scan_repository.py

Handles all Scan model database queries

Every query asks for the scans of one user, so a scan of somebody else is not
found instead of found and then refused. The results come in the same query,
so a list of scans does not cost a further one for each of them.

Key exports:
  ScanRepository - create, read, list, and delete the scans of a user

Connects to:
  Scan.py - the model
  scan_service.py - the only caller in the backend
  config.py - DEFAULT_PAGINATION_LIMIT
"""

from __future__ import annotations

from datetime import UTC, datetime
from sqlalchemy.orm import (
    Session,
    joinedload,
)

from config import settings
from models.Scan import Scan


class ScanRepository:
    """
    Repository for Scan database operations
    """
    @staticmethod
    def create_scan(
        db: Session,
        user_id: int,
        target_url: str,
        scan_date: datetime | None = None,
        commit: bool = True
    ) -> Scan:
        """
        Create a new scan

        Args:
            db: Database session
            user_id: User ID who initiated the scan
            target_url: Target URL to scan
            scan_date: When the scan was initiated (now if None)
            commit: Whether to commit the transaction

        Returns:
            Scan: Created scan instance
        """
        scan = Scan(
            user_id = user_id,
            target_url = target_url,
            scan_date = scan_date or datetime.now(UTC),
        )
        db.add(scan)
        if commit:
            db.commit()
            db.refresh(scan)
        return scan

    @staticmethod
    def get_by_id(db: Session, scan_id: int, user_id: int) -> Scan | None:
        """
        Get a scan of a user by ID with test results loaded

        Args:
            db: Database session
            scan_id: Scan ID
            user_id: User ID of the owner

        Returns:
            Scan | None: Scan instance or None if the user has no such scan
        """
        return (
            db.query(Scan).options(
                joinedload(Scan.test_results)
            ).filter(Scan.id == scan_id,
                     Scan.user_id == user_id).first()
        )

    @staticmethod
    def get_by_user(db: Session,
                    user_id: int,
                    skip: int = 0,
                    limit: int | None = None) -> list[Scan]:
        """
        Get all scans for a user with pagination

        Args:
            db: Database session
            user_id: User ID
            skip: Number of records to skip
            limit: Maximum number of records to return (DEFAULT_PAGINATION_LIMIT)

        Returns:
            list[Scan]: List of scans with test results
        """
        if limit is None:
            limit = settings.DEFAULT_PAGINATION_LIMIT

        return (
            db.query(Scan).options(joinedload(Scan.test_results)).filter(
                Scan.user_id == user_id
            ).order_by(Scan.scan_date.desc()).offset(skip).limit(limit).all()
        )

    @staticmethod
    def delete(db: Session, scan_id: int, user_id: int, commit: bool = True) -> bool:
        """
        Delete a scan of a user (cascades to test results)

        Args:
            db: Database session
            scan_id: Scan ID to delete
            user_id: User ID of the owner
            commit: Whether to commit the transaction

        Returns:
            bool: True if deleted, False if the user has no such scan
        """
        scan = ScanRepository.get_by_id(db, scan_id, user_id)
        if scan:
            db.delete(scan)
            if commit:
                db.commit()
            return True
        return False
