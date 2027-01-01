"""
©AngelaMos | 2026
egress.py

Connections to a target, limited in where they lead and how long they take

Whoever can start a scan decides where this server connects to. Without a
check that includes the database and everything else in its own network.
A name is looked up once, and the connection goes to the address that passed.
A redirect to another host opens a connection of its own and is checked too.

The target decides how fast it answers, and the timeout of a socket starts
anew with every byte. So every single wait, for a name, a connection, or the
next piece of an answer, ends at the latest when the time of the test is over.
Time can also pass without a wait, in what Python does with very long headers.
An answer that has them is refused.

Key exports:
  build_pools() - connection pools that keep to both limits
  PrivateTargetError - raised in place of a connection to an internal address

Connects to:
  base_scanner.py - uses the pools, and tells them how much time is left
  config.py - SCANNER_ALLOW_PRIVATE_TARGETS opens the internal addresses
  scan_service.py - stores the error as a test without a verdict
"""

from __future__ import annotations

import ipaddress
import socket
import time
from collections.abc import Buffer, Callable
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from http.client import HTTPException, HTTPResponse
from io import BufferedReader, RawIOBase
from typing import Any

from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.exceptions import HTTPError, NameResolutionError

from config import settings


NAT64 = ipaddress.ip_network("64:ff9b::/96")
IPV4_BYTES = 4
GLOBAL_UNICAST_IPV6 = ipaddress.ip_network("2000::/3")
MOST_ADDRESSES = 10
MOST_HEADER_BYTES = 65_536


class PrivateTargetError(Exception):
    """
    Raised in place of a connection to an address that is not public
    """


def is_public(address: str) -> bool:
    """
    Check if an IP address can be reached over the internet

    A NAT64 gateway turns an address with its prefix into the IPv4 address at
    the end of it, so that one decides

    Args:
        address: IPv4 or IPv6 address

    Returns:
        bool: False for everything that belongs to a single machine or network
    """
    ip = ipaddress.ip_address(address)

    if ip in NAT64:
        ip = ipaddress.ip_address(ip.packed[-IPV4_BYTES :])

    if ip.version == 6 and ip not in GLOBAL_UNICAST_IPV6:
        return False

    return ip.is_global and not ip.is_multicast


def look_up(host: str, port: int, seconds: float) -> list[str]:
    """
    Ask for the addresses of a host

    Nothing can interrupt a lookup. One that takes too long is left behind in
    a thread of its own, where it ends by itself.

    Args:
        host: Name or IP address
        port: Port to connect to
        seconds: Time to wait for the answer

    Returns:
        list[str]: IP addresses

    Raises:
        OSError: If the host has none, or the answer takes too long
        UnicodeError: If the host cannot be a name
    """
    executor = ThreadPoolExecutor(max_workers = 1)
    lookup = executor.submit(socket.getaddrinfo, host, port, type = socket.SOCK_STREAM)
    executor.shutdown(wait = False)

    try:
        answers = lookup.result(seconds)
    except TimeoutError:
        raise TimeoutError("The name server did not answer in time") from None

    return [str(answer[4][0]) for answer in answers]


def find_public_addresses(host: str, port: int, seconds: float) -> list[str]:
    """
    Resolve a host to the public addresses it has

    A name without any address gets the same error as an internal one. Two
    different errors would tell which names exist in the internal network.

    Args:
        host: Name or IP address
        port: Port to connect to
        seconds: Time the lookup may take

    Returns:
        list[str]: At least one IP address

    Raises:
        PrivateTargetError: If there is none
    """
    try:
        addresses = look_up(host, port, seconds)
    except (OSError, UnicodeError):
        addresses = []

    public = [address for address in addresses if is_public(address)]

    if not public:
        raise PrivateTargetError(
            f"{host} has no public address. Internal targets can only be scanned "
            "with SCANNER_ALLOW_PRIVATE_TARGETS=true"
        )

    return public


class PunctualReader(RawIOBase):
    """
    Reads from a target, and never waits longer than it may
    """
    def __init__(
        self,
        connected: socket.socket,
        source: RawIOBase,
        find_timeout: Callable[[],
                               float],
    ) -> None:
        """
        Initialize reader

        Args:
            connected: Socket that is connected to the target
            source: File that http.client has made of the socket
            find_timeout: Returns the seconds that a read may take right now
        """
        super().__init__()
        self.connected = connected
        self.source = source
        self.find_timeout = find_timeout

    def readable(self) -> bool:
        """
        Tell a buffer around it that it can read
        """
        return True

    def readinto(self, buffer: Buffer) -> int | None:
        """
        Wait for the next piece of an answer

        Args:
            buffer: Takes the data

        Returns:
            int | None: Number of bytes, 0 if the target has hung up
        """
        self.connected.settimeout(self.find_timeout())
        return self.source.readinto(buffer)

    def close(self) -> None:
        """
        Let go of the socket
        """
        self.source.close()
        super().close()


class TargetResponse(HTTPResponse):
    """
    Answer of a target, which may not have more headers than a server needs
    """
    def begin(self) -> None:
        """
        Read the status and the headers

        http.client takes six megabytes of them. Python's cookie jar would
        work on those for half a minute, and nothing could stop it.

        Raises:
            HTTPException: If the headers are too long
        """
        super().begin()

        size = sum(len(name) + len(value) for name, value in self.headers.items())
        if size > MOST_HEADER_BYTES:
            raise HTTPException(f"Target sent {size} bytes of headers")


class TargetConnection(HTTPConnection):
    """
    HTTP connection that keeps to allowed addresses and to the time of its test
    """
    def __init__(
        self,
        *args: Any,
        time_left: Callable[[],
                            float],
        **options: Any,
    ) -> None:
        """
        Initialize connection

        Args:
            *args: Arguments of HTTPConnection
            time_left: Returns the seconds the test has left, or ends the test
            **options: Additional arguments of HTTPConnection
        """
        super().__init__(*args, **options)
        self.time_left = time_left
        self.response_class = self._begin_answer

    @property
    def timeout(self) -> float:
        """
        Seconds that a single wait may take right now
        """
        return min(self.longest_wait, self.time_left())

    @timeout.setter
    def timeout(self, seconds: float) -> None:
        """
        Take over the timeout of a request
        """
        self.longest_wait = seconds

    def _begin_answer(
        self,
        connected: socket.socket,
        *args: Any,
        **options: Any,
    ) -> HTTPResponse:
        """
        Create the response for an answer that is about to arrive

        The status line, the headers, and the body with its chunk sizes and
        trailers all come through the one file that is replaced here

        Args:
            connected: Socket that is connected to the target
            *args: Arguments of HTTPResponse
            **options: Additional arguments of HTTPResponse

        Returns:
            HTTPResponse: Response that has not been read yet
        """
        response = TargetResponse(connected, *args, **options)
        source = response.fp.detach()
        reader = PunctualReader(connected, source, lambda: self.timeout)
        response.fp = BufferedReader(reader)
        return response

    def _find_addresses(self) -> list[str]:
        """
        Look up the host and leave out what a scan may not connect to

        Returns:
            list[str]: At least one IP address

        Raises:
            PrivateTargetError: If the host has no address that is allowed
            NameResolutionError: If it has none at all, and all are allowed
        """
        if not settings.SCANNER_ALLOW_PRIVATE_TARGETS:
            return find_public_addresses(self.host, self.port, self.timeout)

        try:
            return look_up(self.host, self.port, self.timeout)
        except (OSError, UnicodeError) as e:
            raise NameResolutionError(self.host, self, e) from e

    def _new_conn(self) -> socket.socket:
        """
        Connect to an address that was checked instead of to the name

        Another lookup of the name could have another answer. All addresses
        together get the time of one connection attempt, in equal shares, so
        one that says nothing does not use up the time of the next. Only the
        first few are tried. A name can have thousands, and a single request
        would become as many connections.

        Returns:
            socket.socket: Connected socket

        Raises:
            PrivateTargetError: If the host has no address that is allowed
            HTTPError: If none of the addresses accepts the connection
        """
        host, longest_wait = self.host, self.longest_wait
        addresses = self._find_addresses()[: MOST_ADDRESSES]
        seconds_left = self.timeout
        deadline = time.monotonic() + seconds_left

        while True:
            self.timeout = seconds_left / len(addresses)
            self.host = addresses.pop(0)
            try:
                connected = super()._new_conn()
            except HTTPError:
                seconds_left = deadline - time.monotonic()
                if not addresses or seconds_left <= 0:
                    raise
            else:
                self.timeout = longest_wait
                connected.settimeout(self.timeout)
                return connected
            finally:
                self.host = host


class SecureTargetConnection(TargetConnection, HTTPSConnection):
    """
    HTTPS connection with the same limits
    """


class TargetPool(HTTPConnectionPool):
    """
    Pool of HTTP connections with both limits
    """

    ConnectionCls = TargetConnection


class SecureTargetPool(HTTPSConnectionPool):
    """
    Pool of HTTPS connections with both limits
    """

    ConnectionCls = SecureTargetConnection


def build_pools(time_left: Callable[[], float]) -> dict[str, Any]:
    """
    Make the pools for the requests of one test

    Args:
        time_left: Returns the seconds the test has left, or ends the test

    Returns:
        dict[str, Any]: What creates a pool, for each scheme
    """
    return {
        "http": partial(TargetPool,
                        time_left = time_left),
        "https": partial(SecureTargetPool,
                         time_left = time_left),
    }
