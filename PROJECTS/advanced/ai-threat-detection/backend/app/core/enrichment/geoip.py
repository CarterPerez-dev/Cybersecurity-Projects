"""
©AngelaMos | 2026
geoip.py

Async GeoIP lookup service backed by MaxMind GeoLite2-City
database

lookup resolves an IP to a GeoResult (country ISO code, city,
lat, lon), skipping private/loopback addresses and unknown
entries. Without a database, every lookup returns None. All
blocking geoip2 calls run in a thread via asyncio.to_thread

geoipupdate downloads the database into a shared volume, in a
new installation possibly after the backend has started, and
replaces it every week. start therefore looks at the file
every RELOAD_INTERVAL_SECONDS and loads it whenever it is
another one than before. A file that cannot be used is
reported once and leaves the database in use alone

A database that was replaced is not closed, because lookups
in other threads may still be reading it. Python frees it
after the last one

Connects to:
  config.py             - settings.geoip_db_path
  factory.py            - created, started, and stopped in
                           lifespan
  core/ingestion/
    pipeline            - lookup called in feature_worker
"""

import asyncio
import ipaddress
import logging
from dataclasses import dataclass
from pathlib import Path

import geoip2.database
from geoip2.errors import AddressNotFoundError
from maxminddb import InvalidDatabaseError


logger = logging.getLogger(__name__)

RELOAD_INTERVAL_SECONDS = 60.0


@dataclass(frozen = True, slots = True)
class GeoResult:
    """
    Structured GeoIP lookup result.
    """

    country: str | None
    city: str | None
    lat: float | None
    lon: float | None


class GeoIPService:
    """
    Async GeoIP lookup service backed by a local MaxMind GeoLite2-City database.
    """
    def __init__(self, db_path: str) -> None:
        self._db_path = Path(db_path)
        self._reader: geoip2.database.Reader | None = None
        self._file_version: tuple[int, int] | None = None
        self._task: asyncio.Task[None] | None = None

        self._load()
        if self._reader is None:
            logger.warning("No GeoIP database at %s — locations are unknown", db_path)

    def start(self) -> None:
        """
        Load new versions of the database from now on
        """
        self._task = asyncio.create_task(self._watch(), name = "geoip")

    async def stop(self) -> None:
        """
        Stop looking for new versions, and close the database
        """
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions = True)
        if self._reader is not None:
            self._reader.close()
            self._reader = None

    async def lookup(self, ip: str) -> GeoResult | None:
        """
        Look up geographic data for an IP address.
        Returns None for private IPs, unknown addresses, or when no database is loaded.
        """
        if self._reader is None:
            return None

        try:
            if ipaddress.ip_address(ip).is_private:
                return None
        except ValueError:
            return None

        try:
            response = await asyncio.to_thread(self._reader.city, ip)
        except AddressNotFoundError:
            return None

        return GeoResult(
            country = response.country.iso_code,
            city = response.city.name,
            lat = response.location.latitude,
            lon = response.location.longitude,
        )

    async def _watch(self) -> None:
        """
        Load the database again whenever its file has changed
        """
        while True:
            await asyncio.sleep(RELOAD_INTERVAL_SECONDS)
            self._load()

    def _load(self) -> None:
        """
        Open the database, unless this version of the file was tried before
        """
        if not self._db_path.exists():
            return
        try:
            status = self._db_path.stat()
            version = (status.st_ino, status.st_ctime_ns)
            if version == self._file_version:
                return
            self._file_version = version
            self._reader = geoip2.database.Reader(self._db_path)
        except (OSError, ValueError, InvalidDatabaseError) as exc:
            logger.warning("GeoIP database not loaded: %s", exc)
        else:
            logger.info("GeoIP database loaded from %s", self._db_path)
