"""
©AngelaMos | 2026
test_geoip.py

Tests the GeoIPService MaxMind lookup including private IP
handling, error cases, and databases that come and change

Validates GeoResult field storage, successful lookup
returning country/city/lat/lon, private and loopback IPs
returning None without hitting the reader, AddressNotFound
Error returning None, None reader returning None, missing
city name handled gracefully, and non-existent .mmdb path
sets reader to None

The tests about new databases write real files, which place
every address in one country, and replace them the way
geoipupdate does. A database has to be used soon after it
appears, also by the running backend, a file that is not a
database must not cost the one in use, and a lookup that is
under way when an update comes still gets its answer

Connects to:
  core/enrichment/geoip - GeoIPService, GeoResult
  app/factory           - lifespan starts and stops it
"""

import asyncio
import logging
import struct
import threading
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from app.config import settings
from app.core.enrichment import geoip as geoip_module
from app.core.enrichment.geoip import GeoIPService, GeoResult
from app.factory import create_app


PUBLIC_IP = "8.8.8.8"
CHECK_SECONDS = 0.01
TIMEOUT_SECONDS = 10

TEXT, DOUBLE, UINT16, UINT32, MAP, UINT64, ARRAY = 2, 3, 5, 6, 7, 9, 11
METADATA_MARKER = b"\xab\xcd\xefMaxMind.com"
RECORD_BYTES = 3
SEPARATOR = bytes(16)


def _field(kind: int, size: int, data: bytes = b"") -> bytes:
    """
    Value in the data format of MaxMind databases, behind its type and size
    """
    if kind > MAP:
        return bytes([size, kind - MAP]) + data
    return bytes([kind << 5 | size]) + data


def _text(value: str) -> bytes:
    """
    Text of up to 28 characters, the most that fits this way
    """
    return _field(TEXT, len(value), value.encode())


def _number(kind: int, value: int) -> bytes:
    """
    Unsigned number without leading zeros
    """
    data = value.to_bytes(8).lstrip(b"\0")
    return _field(kind, len(data), data)


def _map(**fields: bytes) -> bytes:
    """
    Map from names to values that are already encoded
    """
    entries = b"".join(_text(name) + value for name, value in fields.items())
    return _field(MAP, len(fields), entries)


def _write_database(path: Path, country: str) -> None:
    """
    Put a database at the path in one step. Its tree is a single node, both
    sides of which lead to the first entry of the data
    """
    entry = _map(
        country = _map(iso_code = _text(country)),
        location = _map(latitude = _field(DOUBLE,
                                          8,
                                          struct.pack(">d",
                                                      1.5))),
    )
    metadata = _map(
        node_count = _number(UINT32,
                             1),
        record_size = _number(UINT16,
                              RECORD_BYTES * 8),
        ip_version = _number(UINT16,
                             4),
        database_type = _text("GeoLite2-City"),
        languages = _field(ARRAY,
                           0),
        binary_format_major_version = _number(UINT16,
                                              2),
        binary_format_minor_version = _number(UINT16,
                                              0),
        build_epoch = _number(UINT64,
                              1),
        description = _map(),
    )
    first_entry = (1 + len(SEPARATOR)).to_bytes(RECORD_BYTES)
    download = path.with_suffix(".temporary")
    download.write_bytes(
        first_entry * 2 + SEPARATOR + entry + METADATA_MARKER + metadata
    )
    download.replace(path)


async def _located(service: GeoIPService, country: str) -> None:
    """
    Wait until lookups end in this country
    """
    geo = None
    async with asyncio.timeout(TIMEOUT_SECONDS):
        while geo is None or geo.country != country:
            await asyncio.sleep(CHECK_SECONDS)
            geo = await service.lookup(PUBLIC_IP)


def _mock_city_response(
    country_iso: str = "US",
    city_name: str = "Los Angeles",
    lat: float = 34.0522,
    lon: float = -118.2437,
) -> MagicMock:
    """
    Build a mock geoip2 City response object.
    """
    response = MagicMock()
    response.country.iso_code = country_iso
    response.city.name = city_name
    response.location.latitude = lat
    response.location.longitude = lon
    return response


@pytest.fixture
def mock_reader() -> MagicMock:
    """
    A mock geoip2 database reader.
    """
    reader = MagicMock()
    reader.city.return_value = _mock_city_response()
    return reader


def test_geo_result_fields() -> None:
    """
    GeoResult stores country, city, latitude, and longitude.
    """
    result = GeoResult(country = "US", city = "Seattle", lat = 47.6, lon = -122.3)
    assert result.country == "US"
    assert result.city == "Seattle"
    assert result.lat == 47.6
    assert result.lon == -122.3


@pytest.mark.asyncio
async def test_lookup_returns_geo_result(mock_reader) -> None:
    """
    Successful lookup returns a populated GeoResult.
    """
    service = GeoIPService.__new__(GeoIPService)
    service._reader = mock_reader

    result = await service.lookup("8.8.8.8")
    assert result is not None
    assert result.country == "US"
    assert result.city == "Los Angeles"
    assert result.lat == pytest.approx(34.0522)
    assert result.lon == pytest.approx(-118.2437)


@pytest.mark.asyncio
async def test_lookup_private_ip_returns_none(mock_reader) -> None:
    """
    Private/loopback IPs return None without hitting the reader.
    """
    service = GeoIPService.__new__(GeoIPService)
    service._reader = mock_reader

    assert await service.lookup("192.168.1.1") is None
    assert await service.lookup("127.0.0.1") is None
    assert await service.lookup("10.0.0.1") is None
    mock_reader.city.assert_not_called()


@pytest.mark.asyncio
async def test_lookup_address_not_found_returns_none(mock_reader) -> None:
    """
    AddressNotFoundError from the reader returns None.
    """
    from geoip2.errors import AddressNotFoundError

    mock_reader.city.side_effect = AddressNotFoundError("8.8.8.8")
    service = GeoIPService.__new__(GeoIPService)
    service._reader = mock_reader

    assert await service.lookup("8.8.8.8") is None


@pytest.mark.asyncio
async def test_lookup_no_reader_returns_none() -> None:
    """
    When no .mmdb file is available, all lookups return None.
    """
    service = GeoIPService.__new__(GeoIPService)
    service._reader = None

    assert await service.lookup("8.8.8.8") is None


@pytest.mark.asyncio
async def test_lookup_missing_city_name(mock_reader) -> None:
    """
    Responses with None city name are handled gracefully.
    """
    mock_reader.city.return_value = _mock_city_response(
        city_name = None,
        lat = 0.0,
        lon = 0.0
    )
    service = GeoIPService.__new__(GeoIPService)
    service._reader = mock_reader

    result = await service.lookup("1.1.1.1")
    assert result is not None
    assert result.country == "US"
    assert result.city is None


def test_service_init_missing_db(tmp_path) -> None:
    """
    Initializing with a non-existent .mmdb file sets reader to None.
    """
    service = GeoIPService(db_path = str(tmp_path / "missing.mmdb"))
    assert service._reader is None


@pytest.fixture
def quick_checks(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    Look for a new database more often than in production
    """
    monkeypatch.setattr(geoip_module, "RELOAD_INTERVAL_SECONDS", CHECK_SECONDS)


async def test_database_present_at_the_start_is_used(tmp_path: Path) -> None:
    """
    The first lookup already has a location
    """
    database = tmp_path / "GeoLite2-City.mmdb"
    _write_database(database, "US")

    result = await GeoIPService(str(database)).lookup(PUBLIC_IP)

    assert result == GeoResult(country = "US", city = None, lat = 1.5, lon = None)


@pytest.mark.usefixtures("quick_checks")
async def test_running_backend_uses_a_database_that_comes_late() -> None:
    """
    In a new installation, the backend can be up before the first download is
    """
    app = create_app()
    async with app.router.lifespan_context(app):
        assert await app.state.geoip.lookup(PUBLIC_IP) is None
        _write_database(Path(settings.geoip_db_path), "US")
        await _located(app.state.geoip, "US")


@pytest.mark.usefixtures("quick_checks")
async def test_updated_database_is_used(tmp_path: Path) -> None:
    """
    An update replaces the database while lookups go on
    """
    database = tmp_path / "GeoLite2-City.mmdb"
    _write_database(database, "US")
    service = GeoIPService(str(database))
    service.start()

    for country in ("DE", "FR"):
        _write_database(database, country)
        await _located(service, country)
    await service.stop()


@pytest.mark.usefixtures("quick_checks")
@pytest.mark.parametrize("content", [b"", b"<html>quota exceeded</html>"])
async def test_unusable_update_keeps_the_old_database(
    content: bytes,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    A file that is not a database is reported once, and the next good one
    is used
    """
    database = tmp_path / "GeoLite2-City.mmdb"
    _write_database(database, "US")
    service = GeoIPService(str(database))
    service.start()

    database.with_suffix(".temporary").write_bytes(content)
    database.with_suffix(".temporary").replace(database)
    async with asyncio.timeout(TIMEOUT_SECONDS):
        while not caplog.records:
            await asyncio.sleep(CHECK_SECONDS)
    await asyncio.sleep(CHECK_SECONDS * 10)
    await _located(service, "US")
    assert [record.levelno for record in caplog.records] == [logging.WARNING]

    _write_database(database, "DE")
    await _located(service, "DE")
    await service.stop()


def test_unusable_database_does_not_stop_the_start(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    Requests are scored without a location instead
    """
    database = tmp_path / "GeoLite2-City.mmdb"
    database.write_bytes(b"not a database")

    assert GeoIPService(str(database))._reader is None
    assert str(database) in caplog.text


@pytest.mark.usefixtures("quick_checks")
async def test_lookup_under_way_survives_an_update(tmp_path: Path) -> None:
    """
    The replaced database stays open until its last lookup is done
    """
    database = tmp_path / "GeoLite2-City.mmdb"
    _write_database(database, "US")
    service = GeoIPService(str(database))
    under_way, updated = threading.Event(), threading.Event()
    reader = service._reader

    def answer_late(ip: str) -> object:
        under_way.set()
        updated.wait(TIMEOUT_SECONDS)
        return reader.city(ip)

    slow_reader = MagicMock(city = answer_late, close = reader.close)
    service._reader = slow_reader
    lookup = asyncio.create_task(service.lookup(PUBLIC_IP))
    await asyncio.to_thread(under_way.wait, TIMEOUT_SECONDS)

    service.start()
    _write_database(database, "DE")
    async with asyncio.timeout(TIMEOUT_SECONDS):
        while service._reader is slow_reader:
            await asyncio.sleep(CHECK_SECONDS)
    updated.set()

    result = await lookup
    assert result is not None
    assert result.country == "US"
    await service.stop()
