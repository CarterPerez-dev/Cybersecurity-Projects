"""
©AngelaMos | 2026
egress.py

Connections that only lead to public addresses

Whoever can start a scan decides where this server connects to. Without a
check that includes the database and everything else in its own network.
A name is looked up once, and the connection goes to the address that passed.
A redirect to another host opens a connection of its own and is checked too.

Key exports:
  PUBLIC_POOLS - connection pools that refuse internal addresses
  find_public_addresses() - looks a name up and leaves internal ones out
  PrivateTargetError - raised in place of the connection

Connects to:
  base_scanner.py - uses the pools unless the settings allow internal targets
  scan_service.py - stores the error as a test without a verdict
"""

from __future__ import annotations

import ipaddress
import socket
import time

from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.exceptions import HTTPError


class PrivateTargetError(Exception):
    """
    Raised in place of a connection to an address that is not public
    """


def is_public(address: str) -> bool:
    """
    Check if an IP address can be reached over the internet

    Args:
        address: IPv4 or IPv6 address

    Returns:
        bool: False for loopback, private, link-local, and reserved addresses
    """
    return ipaddress.ip_address(address).is_global


def find_public_addresses(host: str, port: int) -> list[str]:
    """
    Resolve a host to the public addresses it has

    A name without any address gets the same error as an internal one. Two
    different errors would tell which names exist in the internal network.

    Args:
        host: Name or IP address
        port: Port to connect to

    Returns:
        list[str]: At least one IP address

    Raises:
        PrivateTargetError: If there is none
    """
    try:
        answers = socket.getaddrinfo(host, port, type = socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        answers = []

    addresses = [str(answer[4][0]) for answer in answers]
    public = [address for address in addresses if is_public(address)]

    if not public:
        raise PrivateTargetError(
            f"{host} has no public address. Internal targets can only be scanned "
            "with SCANNER_ALLOW_PRIVATE_TARGETS=true"
        )

    return public


class PublicHTTPConnection(HTTPConnection):
    """
    HTTP connection that refuses internal addresses
    """
    def _new_conn(self) -> socket.socket:
        """
        Connect to an address that was checked instead of to the name

        Another lookup of the name could have another answer. All addresses
        together get the time of one connection attempt.

        Returns:
            socket.socket: Connected socket

        Raises:
            PrivateTargetError: If the host has no public address
            HTTPError: If none of the public ones accepts the connection
        """
        host = self.host
        addresses = find_public_addresses(host, self.port)
        deadline = time.monotonic() + self.timeout

        while True:
            self.host = addresses.pop(0)
            try:
                return super()._new_conn()
            except HTTPError:
                self.timeout = deadline - time.monotonic()
                if not addresses or self.timeout <= 0:
                    raise
            finally:
                self.host = host


class PublicHTTPSConnection(PublicHTTPConnection, HTTPSConnection):
    """
    HTTPS connection that refuses internal addresses
    """


class PublicHTTPPool(HTTPConnectionPool):
    """
    Pool of HTTP connections that refuse internal addresses
    """

    ConnectionCls = PublicHTTPConnection


class PublicHTTPSPool(HTTPSConnectionPool):
    """
    Pool of HTTPS connections that refuse internal addresses
    """

    ConnectionCls = PublicHTTPSConnection


PUBLIC_POOLS = {"http": PublicHTTPPool, "https": PublicHTTPSPool}
