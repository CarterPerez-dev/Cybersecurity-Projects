"""
©AngelaMos | 2026
dbip.py

Downloads the free Lite databases of DB-IP

DB-IP publishes a city and an ASN database on the first day of every month.
Anybody can download them without an account and use them under CC BY 4.0, as
long as the pages that show their content link back to DB-IP. In the first
hours of a month the new edition can be missing, and the one before is the
newest there is

DbIpClient.download unpacks the file next to its destination, has it opened as
a test, in a thread, and moves it over the old one at the end. What is at the
destination is therefore always a database that works, however a download
fails. The file keeps the time at which DB-IP published it. That is its age,
and it lets the server answer 304 instead of sending the same edition twice

A file that is of no use is rejected, and the edition before takes its place.
With a try every hour, the same file would come to 1.4 GB a day. The client
therefore remembers the ETag and the date of a rejected file, and asks for any
other one from then on. It does not remember an answer from which nothing can
be unpacked. That is an error page, which is newer than the file it hides, and
a server that only compares dates would keep the file back. A broken connection
or a full disk is not the fault of the file, and the next try starts over

Every download ends, whatever the server does. TIMEOUT_SECONDS is how long it
may be silent, MAX_DOWNLOAD_SECONDS how long a try may take altogether, which
is enough for a line with 300 kbit/s, and MAX_DATABASE_BYTES how much of the
disk a file may take, four times as much as the largest one does today. What
comes after the end of a file is not read, because zlib would collect it in
memory

Connects to:
  core/enrichment/geoip - calls download for its databases, and
                           opens them for it
"""

import asyncio
import logging
import os
import time
import zlib
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from email.utils import format_datetime, parsedate_to_datetime
from pathlib import Path
from typing import NamedTuple

import httpx
from geoip2.database import Reader


logger = logging.getLogger(__name__)

DOWNLOAD_URL = "https://download.db-ip.com/free/{name}-{month:%Y-%m}.mmdb.gz"
CITY_FILENAME = "dbip-city-lite.mmdb"
ASN_FILENAME = "dbip-asn-lite.mmdb"

TIMEOUT_SECONDS = 30.0
MAX_DOWNLOAD_SECONDS = 1800.0
MAX_DATABASE_BYTES = 500_000_000
UNFINISHED_SUFFIX = ".download"
GZIP_WINDOW_BITS = zlib.MAX_WBITS | 16

Opener = Callable[[Path], Reader]


class Rejection(NamedTuple):
    """
    Why a file is of no use, and the headers that ask for any other one
    """

    reason: str
    condition: dict[str, str]


class DbIpClient:
    """
    Downloads the newest editions, and remembers which files were of no use
    """
    def __init__(self) -> None:
        self._rejected: dict[str, Rejection] = {}

    async def download(
        self,
        path: Path,
        newer_than: float,
        open_database: Opener,
    ) -> None:
        """
        Replace the database at the path with the newest edition of the same name
        that can be opened, unless that was published before the given time
        """
        this_month, last_month = _newest_months(datetime.now(UTC).date())
        since = datetime.fromtimestamp(newer_than, UTC)
        if_newer = {"If-Modified-Since": format_datetime(since, usegmt = True)}
        try:
            async with (
                    asyncio.timeout(MAX_DOWNLOAD_SECONDS),
                    httpx.AsyncClient(
                        headers = {"Accept-Encoding": "identity"},
                        timeout = TIMEOUT_SECONDS,
                        follow_redirects = True,
                    ) as client,
            ):
                for month in (this_month, last_month):
                    url = DOWNLOAD_URL.format(name = path.stem, month = month)
                    rejection = self._rejected.get(url)
                    condition = rejection.condition if rejection else if_newer
                    async with client.stream("GET",
                                             url,
                                             headers = condition) as response:
                        if (response.status_code == httpx.codes.NOT_FOUND
                                and month == this_month):
                            continue
                        if response.status_code != httpx.codes.NOT_MODIFIED:
                            response.raise_for_status()
                            rejection = await _store(response, path, open_database)
                    if rejection is None:
                        self._rejected.pop(url, None)
                        return
                    if rejection.condition:
                        self._rejected[url] = rejection
                    logger.warning(
                        "GeoIP database %s rejected: %s",
                        url,
                        rejection.reason,
                    )
        except TimeoutError as exc:
            raise TimeoutError(
                f"not complete after {MAX_DOWNLOAD_SECONDS:.0f} seconds"
            ) from exc


def _newest_months(today: date) -> tuple[date, date]:
    """
    A day of this month, and one of the month before
    """
    return today, today.replace(day = 1) - timedelta(days = 1)


def _published(response: httpx.Response) -> float:
    """
    When the file was published. Without a usable date, it counts as new
    """
    try:
        return parsedate_to_datetime(response.headers["Last-Modified"]).timestamp()
    except (KeyError, ValueError):
        return time.time()


def _any_file_but(response: httpx.Response) -> dict[str, str]:
    """
    Headers that ask for another file than this one, as far as it has an ETag
    or a date. The ETag comes first for a server that knows both
    """
    validators = {
        "If-None-Match": response.headers.get("ETag"),
        "If-Modified-Since": response.headers.get("Last-Modified"),
    }
    return {name: value for name, value in validators.items() if value}


async def _store(
    response: httpx.Response,
    path: Path,
    open_database: Opener,
) -> Rejection | None:
    """
    Unpack the answer and move it to the path, unless it is of no use.
    Unpacking happens on the event loop. A chunk is 64 KB at most and takes
    about a millisecond, so nothing else has to wait for long, and a download
    can be cancelled between two of them
    """
    logger.info("Downloading %s", response.url)
    unfinished = path.with_suffix(UNFINISHED_SUFFIX)
    unpacker = zlib.decompressobj(GZIP_WINDOW_BITS)
    size = 0
    path.parent.mkdir(parents = True, exist_ok = True)
    try:
        with unfinished.open("wb") as file:
            async for chunk in response.aiter_raw():
                unpacked = unpacker.decompress(chunk)
                size += len(unpacked)
                if size > MAX_DATABASE_BYTES:
                    raise ValueError(
                        f"the file unpacks to more than {MAX_DATABASE_BYTES} bytes"
                    )
                file.write(unpacked)
                if unpacker.eof:
                    break
            else:
                raise EOFError("the file ends too early")
        await asyncio.to_thread(lambda: open_database(unfinished).close())

        published = _published(response)
        os.utime(unfinished, (published, published))
        unfinished.replace(path)
    except (httpx.HTTPError, OSError):
        raise
    except Exception as exc:
        condition = _any_file_but(response) if size else {}
        return Rejection(f"{type(exc).__name__}: {exc}", condition)
    finally:
        unfinished.unlink(missing_ok = True)
    return None
