"""
©AngelaMos | 2026
rate_limit.py

Request limits, counted for each client and route

The counter belongs to the route and not to the address of a page, so the IDs
of all scans together have one limit. It is in the memory of one worker, and
every worker counts for itself.

Key exports:
  limiter - its limit() sets the limit of a route
  identify_client() - whose requests are counted together

Connects to:
  auth.py, scans.py - give each of their routes a limit
  scan_service.py - counts the running scans of the same clients
  factory.py - answers a request beyond the limit
  compose.yml, dev.compose.yml - FORWARDED_ALLOW_IPS, for clients behind nginx
"""

from ipaddress import AddressValueError, IPv6Address, IPv6Network

from fastapi import Request
from slowapi import Limiter
from slowapi.util import get_remote_address


IPV6_CLIENT_PREFIX = 64


def identify_client(request: Request) -> str:
    """
    Name the client behind a request

    An IPv6 customer gets a whole network and could take a new address from it
    for every request, so the network counts

    Args:
        request: Request with the address it came from

    Returns:
        str: IPv4 address, or IPv6 network
    """
    name = get_remote_address(request)

    try:
        address = IPv6Address(name)
    except AddressValueError:
        return name

    if address.ipv4_mapped:
        return str(address.ipv4_mapped)

    return str(IPv6Network((address, IPV6_CLIENT_PREFIX), strict = False))


limiter = Limiter(key_func = identify_client, key_style = "endpoint")
