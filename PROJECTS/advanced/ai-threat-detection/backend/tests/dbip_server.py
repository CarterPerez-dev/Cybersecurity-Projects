"""
©AngelaMos | 2026
dbip_server.py

Stand-in for the server that DB-IP publishes its databases on

It has both databases for this month and for the one before,
and the newest month that anybody asks for is this month. Like
the real one, it gives every file a date and an ETag. A client
that sends them back asks for another file, and gets a 304 as
long as there is none. It has to ask for the file as it is,
because a CDN like the one in front of DB-IP may compress it
once more otherwise. A test can replace the files of a month
or take them away, change the status or the headers, let the
server stall in the middle of a file, or have it send one that
never ends. That one grows slowly enough for the disk of a
client that does not give up in time

Connects to:
  tests/conftest         - dbip_server fixture
  tests/mmdb             - content of the files
  core/enrichment/dbip   - DOWNLOAD_URL, whose path it serves
"""

import asyncio
import gzip
import re
import zlib
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from email import message_from_string
from email.message import Message
from email.utils import format_datetime, parsedate_to_datetime
from urllib.parse import urlsplit

from app.core.enrichment.dbip import DOWNLOAD_URL, GZIP_WINDOW_BITS
from tests.mmdb import asn_database, city_database


DOWNLOAD_PATH = urlsplit(DOWNLOAD_URL).path
DATE_AND_ETAG = "Last-Modified: {date}\r\nETag: {etag}\r\n"
A_MONTH = timedelta(days = 30)
ENDLESS_CHUNK = bytes(65536)
ENDLESS_PAUSE_SECONDS = 0.01


class DbIpServer:
    """
    What the server has, and which databases of which month it was asked for and
    has sent
    """
    def __init__(self) -> None:
        self.files = {
            "dbip-city-lite": gzip.compress(city_database()),
            "dbip-asn-lite": gzip.compress(asn_database()),
        }
        self.files_of_last_month = self.files
        self.published = datetime.now(UTC).replace(microsecond = 0)
        self.headers = DATE_AND_ETAG
        self.status = 200
        self.stalls = False
        self.endless = ""
        self.requests: list[tuple[str, str]] = []
        self.sent: list[tuple[str, str]] = []

    async def answer(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        """
        Send what a request asks for, unless the client leaves before it has
        asked. A server that stalls keeps the second half of the file until the
        client gives up, which can reset the connection
        """
        try:
            head = (await reader.readuntil(b"\r\n\r\n")).decode()
        except asyncio.IncompleteReadError:
            writer.close()
            return
        request, _, fields = head.partition("\r\n")
        headers = message_from_string(fields)
        wanted = re.match(r"GET /free/(.+)-(\d{4}-\d\d)\.mmdb\.gz HTTP", request)
        assert wanted is not None
        assert headers["Accept-Encoding"] == "identity"
        name, month = wanted.groups()
        self.requests.append((name, month))
        if name == self.endless:
            await _send_without_end(writer)
            return

        files, published = self.files, self.published
        if month < max(asked for _, asked in self.requests):
            files, published = self.files_of_last_month, published - A_MONTH

        status, body = self.status, files.get(name, b"")
        etag = f'"{zlib.crc32(body)}"'
        if name not in files:
            status = 404
        elif _is_unwanted(headers, published, etag):
            status, body = 304, b""
        if status == 200:
            self.sent.append((name, month))
        date = format_datetime(published, usegmt = True)
        writer.write(
            f"HTTP/1.1 {status} Something\r\n"
            f"{self.headers.format(date = date, etag = etag)}"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n".encode()
        )
        writer.write(body[: len(body) // 2])
        if self.stalls:
            with suppress(ConnectionError):
                await reader.read()
        writer.write(body[len(body) // 2 :])
        writer.close()


def _is_unwanted(headers: Message, published: datetime, etag: str) -> bool:
    """
    Whether the client asks for another file than this one. By the rules of
    HTTP, the date does not count if there is an ETag
    """
    if "If-None-Match" in headers:
        return headers["If-None-Match"] == etag
    return parsedate_to_datetime(headers["If-Modified-Since"]) >= published


async def _send_without_end(writer: asyncio.StreamWriter) -> None:
    """
    Send a few bytes at a time that unpack to much more, until the client gives
    up
    """
    packer = zlib.compressobj(wbits = GZIP_WINDOW_BITS)
    writer.write(b"HTTP/1.1 200 Something\r\nConnection: close\r\n\r\n")
    while not writer.is_closing():
        writer.write(packer.compress(ENDLESS_CHUNK) + packer.flush(zlib.Z_SYNC_FLUSH))
        await asyncio.sleep(ENDLESS_PAUSE_SECONDS)
