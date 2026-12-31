"""
©AngelaMos | 2026
geoip.py

Async lookup of where an address is and whose network it
belongs to, in databases on the local disk

GeoIPService.lookup resolves an IP to a GeoResult: country, city, and
coordinates from a city database, number and owner of the network from an ASN
database, and the publisher of the two, whom a page that shows the result has
to credit. Private addresses and those that neither database knows have none.
Without a database, every lookup returns None. Lookups, and the opening of a
database, run in a thread via asyncio.to_thread, because both can have to wait
for the disk

There can be databases of two publishers. Those of DB-IP need no account, and
the service downloads them itself. Those of MaxMind do, and MaxMind's program
geoipupdate puts them where GEOIP_DB_PATH points. The publisher of the newest
city database is in use, for both databases, because a result names one. As
long as somebody keeps MaxMind's up to date, nothing is downloaded

GeoIPService.start looks for databases that are missing or older than
MAX_AGE_SECONDS, now and every RENEWAL_INTERVAL_SECONDS. This goes on in the
background. Only a start without a city database waits for the first
downloads, so that the first requests have a place too, and never longer than
FIRST_DOWNLOAD_SECONDS. A download that fails leaves the old database in use

Every RELOAD_INTERVAL_SECONDS the service also looks at the files and opens
those that are other ones than before, whoever wrote them. If such a file
cannot be used, the log says so once, and the database in use stays

Connects to:
  factory.py              - created with settings.geoip_db_path and
                             geoip_download_dir, started and stopped in lifespan
  core/enrichment/dbip    - DbIpClient
  schemas/threats         - GeoSource
  core/ingestion/pipeline - lookup called in feature_worker
"""

import asyncio
import ipaddress
import logging
import threading
import time
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NamedTuple

from geoip2.database import Reader
from geoip2.errors import AddressNotFoundError

from app.core.enrichment.dbip import ASN_FILENAME, CITY_FILENAME, DbIpClient
from app.schemas.threats import GeoSource


logger = logging.getLogger(__name__)

MAXMIND_ASN_FILENAME = "GeoLite2-ASN.mmdb"
SAMPLE_ADDRESS = "208.67.222.222"

MAX_AGE_SECONDS = 31 * 86400
RELOAD_INTERVAL_SECONDS = 60.0
RENEWAL_INTERVAL_SECONDS = 3600.0
FIRST_DOWNLOAD_SECONDS = 15.0


@dataclass(frozen = True, slots = True)
class GeoResult:
    """
    What the databases of one publisher say about an address
    """

    country: str | None = None
    country_name: str | None = None
    city: str | None = None
    lat: float | None = None
    lon: float | None = None
    asn: int | None = None
    org: str | None = None
    source: GeoSource | None = None


class DatabaseFile:
    """
    A database for one kind of lookup that is opened again whenever its file is
    another one
    """
    def __init__(self, path: Path, lookup: Callable[[Reader, str], object]) -> None:
        self.path = path
        self.reader: Reader | None = None
        self.modified = 0.0
        self._lookup = lookup
        self._version: tuple[int, int] | None = None
        self._one_at_a_time = threading.Lock()

    @property
    def is_current(self) -> bool:
        """
        Whether there is a database, and one that is not too old
        """
        return time.time() - self.modified < MAX_AGE_SECONDS

    def open(self, path: Path) -> Reader:
        """
        Open a file that is this database, or is to become it. A database for
        another kind of lookup is an error as well. geoip2 opens every kind of
        database, and then refuses each lookup that does not suit it, so this
        makes a lookup before it accepts a file, be it a download or one that
        somebody else has put there
        """
        reader = Reader(path)
        with suppress(AddressNotFoundError):
            self._lookup(reader, SAMPLE_ADDRESS)
        return reader

    def load(self) -> None:
        """
        Open the file, unless this version of it was tried before. A database
        that was replaced is not closed, because lookups in other threads may
        still be reading it. Python frees it after the last one. Threads that
        want to open the file take turns, or a slow one could put an old
        database in the place of a new one
        """
        with self._one_at_a_time:
            if not self.path.exists():
                return
            try:
                status = self.path.stat()
                version = (status.st_ino, status.st_ctime_ns)
                if version == self._version:
                    return
                self._version = version
                self.reader = self.open(self.path)
                self.modified = status.st_mtime
            except Exception as exc:
                logger.warning(
                    "GeoIP database %s not loaded: %s: %s",
                    self.path,
                    type(exc).__name__,
                    exc,
                )
            else:
                logger.info("GeoIP database loaded from %s", self.path)

    def close(self) -> None:
        """
        Close the database, if there is one, and the one that a thread is still
        opening
        """
        with self._one_at_a_time:
            if self.reader is not None:
                self.reader.close()
                self.reader = None


class Databases(NamedTuple):
    """
    The two databases of a publisher
    """

    source: GeoSource
    city: DatabaseFile
    asn: DatabaseFile

    def find(self, ip: str) -> GeoResult | None:
        """
        What they know about an address, or None if neither has it
        """
        found: dict[str, Any] = {}
        if self.city.reader is not None:
            with suppress(AddressNotFoundError):
                place = self.city.reader.city(ip)
                found["country"] = place.country.iso_code
                found["country_name"] = place.country.name
                found["city"] = place.city.name
                found["lat"] = place.location.latitude
                found["lon"] = place.location.longitude
        if self.asn.reader is not None:
            with suppress(AddressNotFoundError):
                network = self.asn.reader.asn(ip)
                found["asn"] = network.autonomous_system_number
                found["org"] = network.autonomous_system_organization
        return GeoResult(**found, source = self.source) if found else None


class GeoIPService:
    """
    Async lookup in the newest databases, which it keeps up to date
    """
    def __init__(self, maxmind_city_path: str, download_dir: str) -> None:
        maxmind_city, downloads = Path(maxmind_city_path), Path(download_dir)
        self._maxmind = Databases(
            source = "MaxMind",
            city = DatabaseFile(maxmind_city,
                                Reader.city),
            asn = DatabaseFile(maxmind_city.parent / MAXMIND_ASN_FILENAME,
                               Reader.asn),
        )
        self._dbip = Databases(
            source = "DB-IP",
            city = DatabaseFile(downloads / CITY_FILENAME,
                                Reader.city),
            asn = DatabaseFile(downloads / ASN_FILENAME,
                               Reader.asn),
        )
        self._files = (
            self._maxmind.city,
            self._maxmind.asn,
            self._dbip.city,
            self._dbip.asn,
        )
        self._dbip_client = DbIpClient()
        self._first_round_over = asyncio.Event()
        self._tasks: list[asyncio.Task[None]] = []

    @property
    def _in_use(self) -> Databases:
        """
        The databases of the publisher with the newest places
        """
        return max(
            self._maxmind,
            self._dbip,
            key = lambda databases: (databases.city.modified, databases.asn.modified),
        )

    async def start(self) -> None:
        """
        Open the databases that are there, and keep them up to date from now on.
        Without a city database, give the first downloads a moment
        """
        await self._load()
        self._tasks = [
            asyncio.create_task(self._watch(),
                                name = "geoip-watch"),
            asyncio.create_task(self._keep_current(),
                                name = "geoip-renewal"),
        ]
        if self._in_use.city.reader is None:
            logger.warning(
                "No GeoIP city database yet — countries and cities are unknown"
            )
            with suppress(TimeoutError):
                async with asyncio.timeout(FIRST_DOWNLOAD_SECONDS):
                    await self._first_round_over.wait()

    async def stop(self) -> None:
        """
        Stop looking for new databases, and close those in use
        """
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions = True)
        for file in self._files:
            await asyncio.to_thread(file.close)

    async def lookup(self, ip: str) -> GeoResult | None:
        """
        Place and network of an address. None if it is private or unknown, or
        while there is no database
        """
        databases = self._in_use
        if databases.city.reader is None and databases.asn.reader is None:
            return None
        try:
            if ipaddress.ip_address(ip).is_private:
                return None
        except ValueError:
            return None
        return await asyncio.to_thread(databases.find, ip)

    async def _watch(self) -> None:
        """
        Open databases that anybody has replaced
        """
        while True:
            await asyncio.sleep(RELOAD_INTERVAL_SECONDS)
            await self._load()

    async def _load(self) -> None:
        """
        Open every file that is another one than before
        """
        for file in self._files:
            await asyncio.to_thread(file.load)

    async def _keep_current(self) -> None:
        """
        Download what is missing or old, unless MaxMind's databases are kept up
        to date
        """
        while True:
            for file in (self._dbip.city, self._dbip.asn):
                if not self._maxmind.city.is_current and not file.is_current:
                    await self._renew(file)
            self._first_round_over.set()
            await asyncio.sleep(RENEWAL_INTERVAL_SECONDS)

    async def _renew(self, file: DatabaseFile) -> None:
        """
        Replace a database by a newer one. Without success, the old one stays
        """
        try:
            await self._dbip_client.download(file.path, file.modified, file.open)
        except Exception as exc:
            logger.warning(
                "GeoIP database %s not downloaded: %s: %s",
                file.path.stem,
                type(exc).__name__,
                exc,
            )
        await asyncio.to_thread(file.load)
