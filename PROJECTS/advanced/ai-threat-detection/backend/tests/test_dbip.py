"""
©AngelaMos | 2026
test_dbip.py

Tests the downloads from DB-IP, against a server in this
process

A download has to end with a database that works at its path,
or with whatever was there before. It must not leave anything
else behind, also when it is cancelled in the middle, and it
has to end, also when the server never does. The newest
edition is the one of this month. The one before takes its
place in the first hours of a month, and also when the file is
of no use. The server must not have to send a file that is
there already, or one that was of no use before. A download
that fails for another reason is repeated

Connects to:
  core/enrichment/dbip  - DbIpClient
  core/enrichment/geoip - DatabaseFile, which checks what
                           arrives
  tests/dbip_server     - the server
  tests/mmdb            - what it serves
"""

import asyncio
import gzip
import time
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from geoip2.database import Reader

from app.core.enrichment import dbip as dbip_module
from app.core.enrichment.dbip import (
    CITY_FILENAME,
    DOWNLOAD_URL,
    DbIpClient,
    _newest_months,
)
from app.core.enrichment.geoip import DatabaseFile
from tests.dbip_server import DATE_AND_ETAG, DbIpServer
from tests.mmdb import asn_database, city_database


CHECK_SECONDS = 0.01
TIMEOUT_SECONDS = 10

OLD_DATABASE = city_database("DE", "Germany", "Berlin")
USELESS_FILE = gzip.compress(asn_database())
ERROR_PAGE = b"<html>quota exceeded</html>"
ONLY_A_DATE = "Last-Modified: {date}\r\n"


@pytest.fixture
def path(tmp_path: Path) -> Path:
    """
    Where the database goes. The directory does not exist yet
    """
    return tmp_path / "geoip" / CITY_FILENAME


async def _download(
    path: Path,
    newer_than: float = 0.0,
    client: DbIpClient | None = None,
) -> None:
    """
    Download the city database the way the service does
    """
    client = client or DbIpClient()
    await client.download(path, newer_than, DatabaseFile(path, Reader.city).open)


def _this_month() -> str:
    """
    The month DB-IP would call its newest edition by
    """
    return f"{datetime.now(UTC):%Y-%m}"


def _month_before(month: str) -> str:
    """
    The month that ended when this one began
    """
    _, before = _newest_months(date.fromisoformat(f"{month}-15"))
    return f"{before:%Y-%m}"


async def test_newest_edition_is_stored(dbip_server: DbIpServer, path: Path) -> None:
    """
    The file is unpacked, as old as DB-IP says, and the only one in its place
    """
    months = {_this_month()}
    await _download(path)
    months.add(_this_month())

    assert path.read_bytes() == city_database()
    assert path.stat().st_mtime == dbip_server.published.timestamp()
    assert [*path.parent.iterdir()] == [path]
    [(name, month)] = dbip_server.requests
    assert name == path.stem
    assert month in months


@pytest.mark.usefixtures("dbip_server")
async def test_new_edition_is_not_written_over_the_one_in_use(path: Path) -> None:
    """
    Lookups that have the old database open go on reading the old one
    """
    path.parent.mkdir()
    path.write_bytes(OLD_DATABASE)

    with path.open("rb") as in_use:
        await _download(path)

        assert in_use.read() == OLD_DATABASE
    assert path.read_bytes() == city_database()


async def test_edition_of_last_month_fills_in(
    dbip_server: DbIpServer,
    path: Path,
) -> None:
    """
    In the first hours of a month, its edition does not exist yet
    """
    dbip_server.files = {}

    await _download(path)

    assert path.read_bytes() == city_database()
    [(_, newest), (_, second)] = dbip_server.requests
    assert second == _month_before(newest)


@pytest.mark.parametrize(
    "headers",
    ["",
     "Last-Modified: yesterday\r\n"],
    ids = ["missing",
           "unreadable"],
)
async def test_file_without_a_date_counts_as_new(
    headers: str,
    dbip_server: DbIpServer,
    path: Path,
) -> None:
    """
    An old one would be downloaded again at every try
    """
    dbip_server.headers = headers
    a_moment_ago = time.time() - 1

    await _download(path)

    assert path.stat().st_mtime > a_moment_ago


@pytest.mark.parametrize(
    ("today",
     "months"),
    [
        (date(2027,
              1,
              1),
         ["2027-01",
          "2026-12"]),
        (date(2027,
              3,
              31),
         ["2027-03",
          "2027-02"]),
        (date(2026,
              12,
              26),
         ["2026-12",
          "2026-11"]),
    ],
)
def test_editions_are_named_after_their_month(today: date, months: list[str]) -> None:
    """
    The addresses are the ones DB-IP documents, across the turn of a year and
    from the last day of a long month
    """
    addresses = [
        DOWNLOAD_URL.format(name = "dbip-asn-lite",
                            month = month) for month in _newest_months(today)
    ]

    assert addresses == [
        f"https://download.db-ip.com/free/dbip-asn-lite-{month}.mmdb.gz"
        for month in months
    ]


async def test_known_edition_is_not_sent_again(
    dbip_server: DbIpServer,
    path: Path,
) -> None:
    """
    A database that DB-IP has nothing newer for stays as it is
    """
    await _download(path)
    before = path.stat()

    await _download(path, newer_than = before.st_mtime)

    assert path.stat() == before
    assert len(dbip_server.requests) == 2
    assert len(dbip_server.sent) == 1


async def test_download_ends_with_the_file(dbip_server: DbIpServer, path: Path) -> None:
    """
    Whatever a server sends after the end is neither waited for nor kept
    """
    file = dbip_server.files[path.stem]
    dbip_server.files[path.stem] = file + bytes(2 * len(file))
    dbip_server.stalls = True

    async with asyncio.timeout(TIMEOUT_SECONDS):
        await _download(path)

    assert path.read_bytes() == city_database()


@pytest.mark.parametrize(
    "answer",
    [
        b"",
        ERROR_PAGE,
        gzip.compress(b"not a database"),
        USELESS_FILE,
        gzip.compress(city_database())[:-20],
        gzip.compress(city_database())[:-4],
        gzip.compress(city_database())[:-4] + b"\xff\xff\xff\xff",
    ],
    ids = [
        "empty",
        "page",
        "no-database",
        "another-kind",
        "incomplete",
        "no-checksum",
        "damaged",
    ],
)
async def test_unusable_file_does_not_replace_the_old_one(
    answer: bytes,
    dbip_server: DbIpServer,
    path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    Whatever the server sends, the database that works stays, and alone. Both
    editions are of no use here, and the log says so
    """
    path.parent.mkdir()
    path.write_bytes(OLD_DATABASE)
    dbip_server.files[path.stem] = answer

    await _download(path)

    assert path.read_bytes() == OLD_DATABASE
    assert [*path.parent.iterdir()] == [path]
    assert caplog.text.count(".mmdb.gz rejected: ") == 2


async def test_useless_edition_gives_way_to_the_one_before(
    dbip_server: DbIpServer,
    path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    The places of last month are better than none. Once they are there, neither
    edition is sent again
    """
    client = DbIpClient()
    dbip_server.files[path.stem] = USELESS_FILE
    dbip_server.files_of_last_month = {path.stem: gzip.compress(OLD_DATABASE)}

    await _download(path, client = client)
    await _download(path, path.stat().st_mtime, client)

    assert path.read_bytes() == OLD_DATABASE
    [(_, newest), (_, second)] = dbip_server.sent
    assert second == _month_before(newest)
    assert f"{path.stem}-{newest}.mmdb.gz rejected: TypeError" in caplog.text


@pytest.mark.parametrize(
    ("headers",
     "change"),
    [(DATE_AND_ETAG,
      timedelta(days = -1)),
     (ONLY_A_DATE,
      timedelta(days = 1))],
    ids = ["etag",
           "date"],
)
async def test_useless_edition_is_sent_only_once(
    headers: str,
    change: timedelta,
    dbip_server: DbIpServer,
    path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    Every try asks for the editions and reports them, but only another file is
    worth a download. With an ETag, it can even be an older one
    """
    client = DbIpClient()
    dbip_server.headers = headers
    dbip_server.files[path.stem] = USELESS_FILE
    for _ in range(3):
        await _download(path, client = client)

    assert not path.exists()
    assert len(dbip_server.requests) == 6
    assert len(dbip_server.sent) == 2
    assert caplog.text.count(" rejected: TypeError") == 6

    dbip_server.files[path.stem] = gzip.compress(city_database())
    dbip_server.published += change
    await _download(path, client = client)
    await _download(path, path.stat().st_mtime, client)

    assert path.read_bytes() == city_database()
    assert len(dbip_server.sent) == 3


@pytest.mark.parametrize(
    "headers",
    [DATE_AND_ETAG,
     ONLY_A_DATE,
     ""],
    ids = ["etag",
           "date",
           "neither"],
)
async def test_page_in_place_of_a_file_does_not_hide_it(
    headers: str,
    dbip_server: DbIpServer,
    path: Path,
) -> None:
    """
    A server in trouble may send one for a while. When the file is back, it is
    older than the page
    """
    client = DbIpClient()
    file = dbip_server.files[path.stem]
    dbip_server.files[path.stem] = ERROR_PAGE
    dbip_server.headers = headers
    await _download(path, client = client)
    assert not path.exists()

    dbip_server.files[path.stem] = file
    dbip_server.published -= timedelta(days = 25)
    dbip_server.headers = DATE_AND_ETAG
    await _download(path, client = client)
    assert path.read_bytes() == city_database()


async def test_page_does_not_undo_what_is_known(
    dbip_server: DbIpServer,
    path: Path,
) -> None:
    """
    A useless edition that comes back after the page is not sent again
    """
    client = DbIpClient()
    for file in (USELESS_FILE, ERROR_PAGE):
        dbip_server.files[path.stem] = file
        await _download(path, client = client)
    sent = [*dbip_server.sent]

    dbip_server.files[path.stem] = USELESS_FILE
    await _download(path, client = client)
    assert dbip_server.sent == sent


async def test_useless_edition_says_nothing_about_the_other(
    dbip_server: DbIpServer,
    path: Path,
) -> None:
    """
    The one of last month could not be downloaded at first. The next try gets
    it although this month's is known to be of no use
    """
    client = DbIpClient()
    dbip_server.files[path.stem] = USELESS_FILE
    dbip_server.files_of_last_month = {}
    with pytest.raises(httpx.HTTPStatusError):
        await _download(path, client = client)

    dbip_server.files_of_last_month = {path.stem: gzip.compress(OLD_DATABASE)}
    await _download(path, client = client)

    assert path.read_bytes() == OLD_DATABASE
    assert len(dbip_server.sent) == 2


async def test_silent_server_is_given_up(
    dbip_server: DbIpServer,
    path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    It keeps the second half of a file to itself. That is not the fault of the
    file, so the next try gets it
    """
    client = DbIpClient()
    path.parent.mkdir()
    path.write_bytes(OLD_DATABASE)
    dbip_server.stalls = True

    with monkeypatch.context() as patch:
        patch.setattr(dbip_module, "TIMEOUT_SECONDS", 0.1)
        async with asyncio.timeout(TIMEOUT_SECONDS):
            with pytest.raises(httpx.TimeoutException):
                await _download(path, client = client)

    assert path.read_bytes() == OLD_DATABASE
    assert [*path.parent.iterdir()] == [path]

    dbip_server.stalls = False
    await _download(path, client = client)
    assert path.read_bytes() == city_database()


async def test_file_that_cannot_be_stored_is_downloaded_again(
    dbip_server: DbIpServer,
    path: Path,
) -> None:
    """
    At first, a directory is in its place. Like a full disk, that is not the
    fault of the file either
    """
    client = DbIpClient()
    path.mkdir(parents = True)
    with pytest.raises(OSError):
        await _download(path, client = client)

    path.rmdir()
    await _download(path, client = client)
    assert path.read_bytes() == city_database()


async def test_download_without_end_is_given_up(
    dbip_server: DbIpServer,
    path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    A server that never falls silent does not take all the time either
    """
    monkeypatch.setattr(dbip_module, "MAX_DOWNLOAD_SECONDS", 0.1)
    path.parent.mkdir()
    path.write_bytes(OLD_DATABASE)
    dbip_server.endless = path.stem

    async with asyncio.timeout(TIMEOUT_SECONDS):
        with pytest.raises(TimeoutError, match = "not complete after"):
            await _download(path)

    assert path.read_bytes() == OLD_DATABASE
    assert [*path.parent.iterdir()] == [path]


async def test_file_without_end_is_of_no_use(
    dbip_server: DbIpServer,
    path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    It does not get all the space on the disk, however much time there is
    """
    monkeypatch.setattr(dbip_module, "MAX_DATABASE_BYTES", 1_000_000)
    path.parent.mkdir()
    path.write_bytes(OLD_DATABASE)
    dbip_server.endless = path.stem

    async with asyncio.timeout(TIMEOUT_SECONDS):
        await _download(path)

    assert path.read_bytes() == OLD_DATABASE
    assert [*path.parent.iterdir()] == [path]
    assert "unpacks to more than 1000000 bytes" in caplog.text


@pytest.mark.parametrize("status", [500, 403])
async def test_server_that_fails_is_an_error(
    status: int,
    dbip_server: DbIpServer,
    path: Path,
) -> None:
    """
    It is not asked for the edition before, because it would fail again
    """
    dbip_server.status = status

    with pytest.raises(httpx.HTTPStatusError):
        await _download(path)

    assert len(dbip_server.requests) == 1
    assert not path.exists()


async def test_server_without_an_edition_is_an_error(
    dbip_server: DbIpServer,
    path: Path,
) -> None:
    """
    Both months are missing
    """
    dbip_server.files.clear()

    with pytest.raises(httpx.HTTPStatusError):
        await _download(path)

    assert len(dbip_server.requests) == 2
    assert not path.exists()


async def test_cancelled_download_leaves_nothing_behind(
    dbip_server: DbIpServer,
    path: Path,
) -> None:
    """
    The backend can stop while a file is on its way
    """
    path.parent.mkdir()
    path.write_bytes(OLD_DATABASE)
    dbip_server.stalls = True

    async with asyncio.timeout(TIMEOUT_SECONDS):
        running = asyncio.create_task(_download(path))
        while len([*path.parent.iterdir()]) < 2:
            await asyncio.sleep(CHECK_SECONDS)
        running.cancel()
        with pytest.raises(asyncio.CancelledError):
            await running

    assert path.read_bytes() == OLD_DATABASE
    assert [*path.parent.iterdir()] == [path]
