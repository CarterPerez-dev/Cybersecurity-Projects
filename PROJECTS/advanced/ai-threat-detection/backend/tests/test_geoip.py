"""
©AngelaMos | 2026
test_geoip.py

Tests the GeoIPService: what a lookup says, which databases
it uses, and how they come, change, and are renewed

The databases are files in the real format, read by the real
library, which place every address they know in one country
and network. They are replaced the way geoipupdate and the
backend do it. A database has to be used soon after it
appears, a file that is not one, or one of another kind, must
not cost the one in use, and a lookup that is under way when
an update comes still gets its answer

DB-IP is played by a server in this process. The service has
to download what is missing or old, and nothing else, and has
to start whatever the server does. MaxMind's databases are
used as long as somebody maintains them

Connects to:
  core/enrichment/geoip - GeoIPService, GeoResult
  core/enrichment/dbip  - names of the files, time limit
  tests/dbip_server     - what there is to download
  tests/mmdb            - content of the databases
"""

import asyncio
import gzip
import logging
import os
import threading
import time
from collections.abc import AsyncIterator, Callable
from datetime import timedelta
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from geoip2.database import Reader
from geoip2.models import City

from app.core.enrichment import dbip as dbip_module
from app.core.enrichment import geoip as geoip_module
from app.core.enrichment.dbip import ASN_FILENAME, CITY_FILENAME
from app.core.enrichment.geoip import (
    MAX_AGE_SECONDS,
    MAXMIND_ASN_FILENAME,
    DatabaseFile,
    GeoIPService,
    GeoResult,
)
from tests.dbip_server import DbIpServer
from tests.mmdb import asn_database, city_database


PUBLIC_IP = "8.8.8.8"
UNKNOWN_IP = "185.222.222.222"
CHECK_SECONDS = 0.01
TIMEOUT_SECONDS = 10
A_DAY_SECONDS = 86400

PLACE_AND_NETWORK = GeoResult(
    country = "US",
    country_name = "United States",
    city = "Mountain View",
    lat = 37.422,
    lon = -122.085,
    asn = 15169,
    org = "Google LLC",
    source = "DB-IP",
)

MAXMIND_CITY = city_database("FR", "France", "Paris", kind = "GeoLite2-City")
MAXMIND_ASN = asn_database(3215, "Orange", kind = "GeoLite2-ASN")

NewService = Callable[[], GeoIPService]


@pytest.fixture
def downloads(tmp_path: Path) -> Path:
    """
    Directory of the databases from DB-IP
    """
    directory = tmp_path / "downloads"
    directory.mkdir()
    return directory


@pytest.fixture
def maxmind(tmp_path: Path) -> Path:
    """
    Directory in which geoipupdate keeps the databases of MaxMind
    """
    directory = tmp_path / "maxmind"
    directory.mkdir()
    return directory


@pytest.fixture
async def new_service(downloads: Path, maxmind: Path) -> AsyncIterator[NewService]:
    """
    Services that look into both directories, and are stopped at the end
    """
    services: list[GeoIPService] = []

    def new() -> GeoIPService:
        """
        Create a service, and remember to stop it
        """
        service = GeoIPService(str(maxmind / "GeoLite2-City.mmdb"), str(downloads))
        services.append(service)
        return service

    yield new
    for service in services:
        await service.stop()


@pytest.fixture
def quick_checks(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    Look for new files more often than in production
    """
    monkeypatch.setattr(geoip_module, "RELOAD_INTERVAL_SECONDS", CHECK_SECONDS)


def _put(path: Path, content: bytes, age: float = 0.0) -> None:
    """
    Put a file at the path in one step, as if it had been written that many
    seconds ago
    """
    unfinished = path.with_suffix(".temporary")
    unfinished.write_bytes(content)
    written = time.time() - age
    os.utime(unfinished, (written, written))
    unfinished.replace(path)


async def _started(new_service: NewService) -> GeoIPService:
    """
    A service that knows which databases there are
    """
    service = new_service()
    async with asyncio.timeout(TIMEOUT_SECONDS):
        await service.start()
    return service


async def _located(service: GeoIPService, country: str | None) -> GeoResult:
    """
    The first lookup that ends in this country, or in an unknown one
    """
    async with asyncio.timeout(TIMEOUT_SECONDS):
        while True:
            geo = await service.lookup(PUBLIC_IP)
            if geo is not None and geo.country == country:
                return geo
            await asyncio.sleep(CHECK_SECONDS)


def _warnings(caplog: pytest.LogCaptureFixture) -> list[str]:
    """
    Everything that was logged as a problem
    """
    return [
        record.getMessage()
        for record in caplog.records
        if record.levelno >= logging.WARNING
    ]


async def test_lookup_names_place_network_and_publisher(
    downloads: Path,
    new_service: NewService,
) -> None:
    """
    The first lookup already has everything the two databases know
    """
    _put(downloads / CITY_FILENAME, city_database())
    _put(downloads / ASN_FILENAME, asn_database())
    service = await _started(new_service)

    assert await service.lookup(PUBLIC_IP) == PLACE_AND_NETWORK


async def test_one_database_is_enough(
    downloads: Path,
    new_service: NewService,
) -> None:
    """
    An address without a network has a place, and one without a place has a
    network
    """
    _put(downloads / CITY_FILENAME, city_database())
    _put(downloads / ASN_FILENAME, asn_database(complete = False))
    placed = await (await _started(new_service)).lookup(UNKNOWN_IP)
    _put(downloads / CITY_FILENAME, city_database(complete = False))
    _put(downloads / ASN_FILENAME, asn_database())
    networked = await (await _started(new_service)).lookup(UNKNOWN_IP)

    assert placed is not None and networked is not None
    assert (placed.country, placed.asn, placed.source) == ("US", None, "DB-IP")
    assert (networked.country,
            networked.asn,
            networked.source) == (None,
                                  15169,
                                  "DB-IP")


@pytest.mark.parametrize(
    ("filename",
     "content",
     "country",
     "asn"),
    [
        (CITY_FILENAME,
         city_database(),
         "US",
         None),
        (ASN_FILENAME,
         asn_database(),
         None,
         15169),
    ],
    ids = ["city",
           "asn"],
)
async def test_database_is_used_without_the_other(
    filename: str,
    content: bytes,
    country: str | None,
    asn: int | None,
    downloads: Path,
    new_service: NewService,
) -> None:
    """
    One of the two downloads can fail, and the other is worth having alone
    """
    _put(downloads / filename, content)

    geo = await (await _started(new_service)).lookup(PUBLIC_IP)
    assert geo is not None
    assert (geo.country, geo.asn, geo.source) == (country, asn, "DB-IP")


@pytest.mark.parametrize(
    "ip",
    [
        UNKNOWN_IP,
        "192.168.1.1",
        "10.0.0.1",
        "127.0.0.1",
        "203.0.113.7",
        "::1",
        "unix:",
    ],
)
async def test_address_without_a_place_has_none(
    ip: str,
    downloads: Path,
    new_service: NewService,
) -> None:
    """
    Addresses the databases do not know, those of private networks, which
    they are not asked about, and whatever else nginx logs in their place. Others
    are found in the same databases
    """
    complete = ip != UNKNOWN_IP
    _put(downloads / CITY_FILENAME, city_database(complete = complete))
    _put(downloads / ASN_FILENAME, asn_database(complete = complete))
    service = await _started(new_service)

    assert await service.lookup(ip) is None
    assert await service.lookup(PUBLIC_IP) == PLACE_AND_NETWORK


async def test_lookup_without_a_database_has_no_result(
    new_service: NewService,
) -> None:
    """
    Requests are scored without a location
    """
    assert await (await _started(new_service)).lookup(PUBLIC_IP) is None


@pytest.mark.parametrize("has_networks", [False, True], ids = ["empty", "networks"])
async def test_start_without_places_waits_for_them(
    has_networks: bool,
    dbip_server: DbIpServer,
    downloads: Path,
    new_service: NewService,
) -> None:
    """
    In a new installation, the first request has a location too. The same goes
    for one that has only got the ASN database so far
    """
    if has_networks:
        _put(downloads / ASN_FILENAME, asn_database())
    service = new_service()
    async with asyncio.timeout(TIMEOUT_SECONDS):
        await service.start()

    assert await service.lookup(PUBLIC_IP) == PLACE_AND_NETWORK
    assert {file.name for file in downloads.iterdir()} == {CITY_FILENAME, ASN_FILENAME}


async def test_new_installation_makes_do_with_last_month(
    dbip_server: DbIpServer,
    new_service: NewService,
) -> None:
    """
    The city database of this month is of no use, so the first request gets its
    place from the one before
    """
    dbip_server.files_of_last_month = {
        "dbip-city-lite": gzip.compress(city_database("DE"))
    }
    dbip_server.files["dbip-city-lite"] = gzip.compress(asn_database())
    service = new_service()
    async with asyncio.timeout(TIMEOUT_SECONDS):
        await service.start()

    geo = await service.lookup(PUBLIC_IP)
    assert geo is not None
    assert (geo.country, geo.asn) == ("DE", 15169)


async def test_start_does_not_wait_for_long(
    dbip_server: DbIpServer,
    new_service: NewService,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    A download that gets stuck neither keeps the backend from starting nor
    from stopping, and the log says what is missing
    """
    monkeypatch.setattr(geoip_module, "FIRST_DOWNLOAD_SECONDS", CHECK_SECONDS)
    dbip_server.stalls = True
    service = new_service()

    async with asyncio.timeout(TIMEOUT_SECONDS):
        await service.start()
        assert await service.lookup(PUBLIC_IP) is None
        await service.stop()

    assert _warnings(caplog) == [
        "No GeoIP city database yet — countries and cities are unknown"
    ]


async def test_start_with_a_city_database_does_not_wait_at_all(
    dbip_server: DbIpServer,
    downloads: Path,
    new_service: NewService,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    An old database is better than a late start
    """
    monkeypatch.setattr(geoip_module, "FIRST_DOWNLOAD_SECONDS", TIMEOUT_SECONDS * 100)
    dbip_server.stalls = True
    _put(
        downloads / CITY_FILENAME,
        city_database("DE"),
        age = MAX_AGE_SECONDS + A_DAY_SECONDS
    )
    service = new_service()

    async with asyncio.timeout(TIMEOUT_SECONDS):
        await service.start()
    assert await _located(service, "DE")


async def test_old_databases_are_renewed_by_the_next_start(
    dbip_server: DbIpServer,
    downloads: Path,
    new_service: NewService,
) -> None:
    """
    A month after they were published, there is a new edition
    """
    too_old = MAX_AGE_SECONDS + A_DAY_SECONDS
    _put(downloads / CITY_FILENAME, city_database("DE"), too_old)
    _put(downloads / ASN_FILENAME, asn_database(3320), too_old)
    service = new_service()
    await service.start()

    geo = await _located(service, "US")
    async with asyncio.timeout(TIMEOUT_SECONDS):
        while geo != PLACE_AND_NETWORK:
            await asyncio.sleep(CHECK_SECONDS)
            geo = await _located(service, "US")


async def test_databases_that_are_not_old_are_left_alone(
    dbip_server: DbIpServer,
    downloads: Path,
    new_service: NewService,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    DB-IP is only asked for the one that is missing, however often the service
    looks
    """
    monkeypatch.setattr(geoip_module, "RENEWAL_INTERVAL_SECONDS", CHECK_SECONDS)
    _put(
        downloads / CITY_FILENAME,
        city_database("DE"),
        MAX_AGE_SECONDS - A_DAY_SECONDS
    )
    service = new_service()
    await service.start()

    async with asyncio.timeout(TIMEOUT_SECONDS):
        while not (downloads / ASN_FILENAME).exists():
            await asyncio.sleep(CHECK_SECONDS)
    await asyncio.sleep(CHECK_SECONDS * 10)

    assert [name for name, _ in dbip_server.requests] == ["dbip-asn-lite"]
    assert await _located(service, "DE")


@pytest.mark.parametrize(
    ("status",
     "content",
     "report"),
    [
        (
            503,
            city_database(),
            "dbip-city-lite not downloaded: HTTPStatusError: Server error '503"
        ),
        (200,
         asn_database(),
         "rejected: TypeError: The city method cannot be used"),
    ],
    ids = ["refused",
           "another-kind"],
)
async def test_failed_download_is_reported_and_repeated(
    status: int,
    content: bytes,
    report: str,
    dbip_server: DbIpServer,
    downloads: Path,
    new_service: NewService,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    The old database stays in use until DB-IP has a city database again. Each
    try leaves a report, and none of them gets the same useless file again
    """
    monkeypatch.setattr(geoip_module, "RENEWAL_INTERVAL_SECONDS", CHECK_SECONDS)
    _put(
        downloads / CITY_FILENAME,
        city_database("DE"),
        MAX_AGE_SECONDS + A_DAY_SECONDS
    )
    dbip_server.status = status
    dbip_server.files["dbip-city-lite"] = gzip.compress(content)
    service = new_service()
    await service.start()

    async with asyncio.timeout(TIMEOUT_SECONDS):
        while caplog.text.count(report) < 5:
            await asyncio.sleep(CHECK_SECONDS)
    assert await _located(service, "DE")
    assert len(dbip_server.sent) == len({*dbip_server.sent})

    dbip_server.status = 200
    dbip_server.files["dbip-city-lite"] = gzip.compress(city_database())
    assert await _located(service, "US")


async def test_download_without_end_costs_one_database(
    dbip_server: DbIpServer,
    new_service: NewService,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    The networks are known although the places never arrive completely, and the
    log says why those are missing
    """
    monkeypatch.setattr(dbip_module, "MAX_DOWNLOAD_SECONDS", 0.5)
    monkeypatch.setattr(geoip_module, "RENEWAL_INTERVAL_SECONDS", CHECK_SECONDS)
    dbip_server.endless = "dbip-city-lite"
    service = new_service()
    async with asyncio.timeout(TIMEOUT_SECONDS):
        await service.start()

    geo = await _located(service, None)
    assert geo.asn == 15169
    assert "dbip-city-lite not downloaded: TimeoutError" in caplog.text


async def test_broken_database_is_downloaded_again(
    dbip_server: DbIpServer,
    downloads: Path,
    new_service: NewService,
) -> None:
    """
    A file that cannot be opened is no database, however new it is
    """
    _put(downloads / CITY_FILENAME, b"not a database")
    service = new_service()
    async with asyncio.timeout(TIMEOUT_SECONDS):
        await service.start()

    assert await service.lookup(PUBLIC_IP) == PLACE_AND_NETWORK


async def test_maintained_databases_of_maxmind_are_used(
    dbip_server: DbIpServer,
    downloads: Path,
    maxmind: Path,
    new_service: NewService,
) -> None:
    """
    With an account, nothing comes from DB-IP, and the result says so
    """
    _put(maxmind / "GeoLite2-City.mmdb", MAXMIND_CITY, A_DAY_SECONDS)
    _put(maxmind / MAXMIND_ASN_FILENAME, MAXMIND_ASN, A_DAY_SECONDS)
    service = new_service()
    await service.start()
    async with asyncio.timeout(TIMEOUT_SECONDS):
        await service._first_round_over.wait()
    geo = await _located(service, "FR")

    assert (geo.asn, geo.org, geo.source) == (3215, "Orange", "MaxMind")
    assert dbip_server.requests == []
    assert [*downloads.iterdir()] == []


@pytest.mark.usefixtures("quick_checks")
async def test_maxmind_takes_over_when_its_databases_arrive(
    dbip_server: DbIpServer,
    maxmind: Path,
    new_service: NewService,
) -> None:
    """
    geoipupdate can be slower than the first start. Until its second database
    is there, the network is unknown, because one credit has to cover both
    """
    dbip_server.published -= timedelta(days = 25)
    service = new_service()
    await service.start()
    assert await _located(service, "US") == PLACE_AND_NETWORK

    _put(maxmind / "GeoLite2-City.mmdb", MAXMIND_CITY)
    geo = await _located(service, "FR")
    assert (geo.asn, geo.source) == (None, "MaxMind")

    _put(maxmind / MAXMIND_ASN_FILENAME, MAXMIND_ASN)
    async with asyncio.timeout(TIMEOUT_SECONDS):
        while geo.asn != 3215:
            await asyncio.sleep(CHECK_SECONDS)
            geo = await _located(service, "FR")


async def test_neglected_databases_of_maxmind_are_replaced(
    dbip_server: DbIpServer,
    maxmind: Path,
    new_service: NewService,
) -> None:
    """
    Nobody has updated them for more than a month, so DB-IP takes over
    """
    too_old = MAX_AGE_SECONDS + A_DAY_SECONDS
    _put(maxmind / "GeoLite2-City.mmdb", MAXMIND_CITY, too_old)
    _put(maxmind / MAXMIND_ASN_FILENAME, MAXMIND_ASN, too_old)
    service = new_service()
    await service.start()

    geo = await _located(service, "US")
    assert geo.source == "DB-IP"


async def test_neglected_databases_are_better_than_none(
    maxmind: Path,
    new_service: NewService,
) -> None:
    """
    Without a way to DB-IP, those of MaxMind stay in use
    """
    _put(maxmind / "GeoLite2-City.mmdb", MAXMIND_CITY, MAX_AGE_SECONDS + A_DAY_SECONDS)
    service = new_service()
    await service.start()

    geo = await _located(service, "FR")
    assert geo.source == "MaxMind"


@pytest.mark.usefixtures("quick_checks")
async def test_replaced_database_is_used(
    downloads: Path,
    new_service: NewService,
) -> None:
    """
    An update replaces the database while lookups go on
    """
    _put(downloads / CITY_FILENAME, city_database("US"))
    service = new_service()
    await service.start()

    for country in ("DE", "FR"):
        _put(downloads / CITY_FILENAME, city_database(country))
        await _located(service, country)


@pytest.mark.usefixtures("quick_checks")
@pytest.mark.parametrize(
    "content",
    [b"",
     b"<html>quota exceeded</html>",
     asn_database()],
    ids = ["empty",
           "page",
           "another-kind"],
)
async def test_unusable_file_keeps_the_old_database(
    content: bytes,
    downloads: Path,
    new_service: NewService,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    A file that is not a city database is reported once, and the next good one
    is used
    """
    _put(downloads / CITY_FILENAME, city_database())
    _put(downloads / ASN_FILENAME, asn_database())
    service = new_service()
    await service.start()

    _put(downloads / CITY_FILENAME, content)
    async with asyncio.timeout(TIMEOUT_SECONDS):
        while not _warnings(caplog):
            await asyncio.sleep(CHECK_SECONDS)
    await asyncio.sleep(CHECK_SECONDS * 10)
    assert await service.lookup(PUBLIC_IP) == PLACE_AND_NETWORK
    assert len(_warnings(caplog)) == 1

    _put(downloads / CITY_FILENAME, city_database("DE"))
    await _located(service, "DE")


@pytest.mark.usefixtures("quick_checks")
async def test_lookup_under_way_survives_an_update(
    downloads: Path,
    new_service: NewService,
) -> None:
    """
    The replaced database stays open until its last lookup is done
    """
    _put(downloads / CITY_FILENAME, city_database("US"))
    service = await _started(new_service)
    file = service._dbip.city
    under_way, updated = threading.Event(), threading.Event()
    reader = file.reader
    assert reader is not None

    def answer_late(ip: str) -> object:
        """
        Read the old database, but only once the update is there
        """
        under_way.set()
        updated.wait(TIMEOUT_SECONDS)
        return reader.city(ip)

    slow_reader = MagicMock(city = answer_late, close = reader.close)
    file.reader = slow_reader
    lookup = asyncio.create_task(service.lookup(PUBLIC_IP))
    await asyncio.to_thread(under_way.wait, TIMEOUT_SECONDS)

    _put(downloads / CITY_FILENAME, city_database("DE"))
    async with asyncio.timeout(TIMEOUT_SECONDS):
        while file.reader is slow_reader:
            await asyncio.sleep(CHECK_SECONDS)
    updated.set()

    result = await lookup
    assert result is not None
    assert result.country == "US"


@pytest.mark.usefixtures("quick_checks")
async def test_event_loop_never_waits_for_a_database(
    dbip_server: DbIpServer,
    downloads: Path,
    new_service: NewService,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Opening one can mean waiting for the disk, and everything else would wait
    too. That is at the start, after a download, and when somebody else has put
    a file there
    """
    threads: dict[str, set[int]] = {}

    class WatchedReader(Reader):
        """
        Reader that writes down in which threads each file is used
        """
        def __init__(self, path: Path) -> None:
            self.users = threads.setdefault(path.name, set())
            self.users.add(threading.get_ident())
            super().__init__(path)

        def city(self, ip: str) -> City:
            """
            Look a place up
            """
            self.users.add(threading.get_ident())
            return super().city(ip)

    monkeypatch.setattr(geoip_module, "Reader", WatchedReader)
    _put(downloads / CITY_FILENAME, city_database("US"))
    service = await _started(new_service)
    assert threads.keys() == {CITY_FILENAME}

    _put(downloads / CITY_FILENAME, city_database("DE"))
    await _located(service, "DE")
    async with asyncio.timeout(TIMEOUT_SECONDS):
        while ASN_FILENAME not in threads:
            await asyncio.sleep(CHECK_SECONDS)

    assert threads.keys() == {CITY_FILENAME, ASN_FILENAME, "dbip-asn-lite.download"}
    for name, users in threads.items():
        assert threading.get_ident() not in users, name


async def test_newest_database_wins_a_race(
    downloads: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    A thread can be slow to open a file that has been replaced since. Another
    one that opens the new file must not be overtaken by it
    """
    path = downloads / CITY_FILENAME
    file = DatabaseFile(path, Reader.city)
    released = threading.Event()
    open_file = file.open

    def open_slowly(path: Path) -> Reader:
        """
        Open the file, and keep the first caller waiting afterwards
        """
        reader = open_file(path)
        if reader.city(PUBLIC_IP).country.iso_code == "DE":
            released.wait(TIMEOUT_SECONDS)
        return reader

    monkeypatch.setattr(file, "open", open_slowly)
    _put(path, city_database("DE"))
    slow = asyncio.create_task(asyncio.to_thread(file.load))
    async with asyncio.timeout(TIMEOUT_SECONDS):
        while file._version is None:
            await asyncio.sleep(CHECK_SECONDS)
    _put(path, city_database("FR"))
    quick = asyncio.create_task(asyncio.to_thread(file.load))
    await asyncio.wait({quick}, timeout = CHECK_SECONDS * 20)
    released.set()
    await asyncio.gather(slow, quick)

    assert file.reader is not None
    assert file.reader.city(PUBLIC_IP).country.iso_code == "FR"
    file.close()
