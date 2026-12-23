"""
ⒸAngelaMos | 2025
ip.py

Client IP extraction and normalization from HTTP requests

Handles the tricky parts of identifying clients by IP. IPv6
addresses get normalized to /64 prefixes because end users
typically control an entire /64 block and can rotate within it.
IPv4-mapped IPv6 addresses get unwrapped to plain IPv4.
For proxied requests, parses X-Forwarded-For using the
rightmost-trusted approach (trusting the entry closest to
your infrastructure, not the client-supplied leftmost one).
The header only counts with TRUST_X_FORWARDED_FOR on, and then only
from a trusted proxy, or from anyone if TRUSTED_PROXIES is empty.
It is the only header that can name the client. X-Real-IP is never
read, because a proxy that does not set it passes on what the client
wrote there.

Key exports:
  IPExtractor - extracts and normalizes client IPs with
    extract(), is_ipv6(), and is_private()
"""

from __future__ import annotations

import logging
from ipaddress import (
    IPv4Address,
    IPv4Network,
    IPv6Address,
    IPv6Network,
    ip_address,
    ip_network,
)
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from starlette.requests import Request


logger = logging.getLogger("fastapi_420")

UNKNOWN_ADDRESS = "0.0.0.0"
MAPPED_PREFIX_LENGTH = 96


def _parse_address(value: str) -> IPv4Address | IPv6Address | None:
    """
    Read an address, unwrapping IPv4 that is mapped into IPv6
    """
    try:
        address = ip_address(value)
    except ValueError:
        return None

    if isinstance(address, IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped

    return address


def _parse_network(entry: str) -> IPv4Network | IPv6Network:
    """
    Read an address or a network, unwrapping IPv4 that is mapped into IPv6
    """
    network = ip_network(entry)
    if isinstance(network, IPv6Network) and network.network_address.ipv4_mapped:
        return ip_network(
            (
                network.network_address.ipv4_mapped,
                network.prefixlen - MAPPED_PREFIX_LENGTH,
            )
        )

    return network


def _parse_forwarded_entry(entry: str) -> IPv4Address | IPv6Address | None:
    """
    Read the address from "ip", "ip:port" or "[ipv6]:port"
    """
    host = entry.strip()
    if host.startswith("["):
        host = host[1 :].partition("]")[0]
    elif host.count(":") == 1:
        host = host.partition(":")[0]

    return _parse_address(host)


class IPExtractor:
    """
    Extract and normalize client IP addresses

    Handles IPv6 /64 prefix normalization since users control
    entire /64 prefixes (~18 quintillion addresses), making
    per-IP limits trivially bypassable without normalization
    """
    def __init__(
        self,
        ipv6_prefix_length: int = 64,
        trusted_proxies: list[str] | None = None,
        trust_x_forwarded_for: bool = False,
    ) -> None:
        self.ipv6_prefix_length = ipv6_prefix_length
        self.trusted_proxies = [
            _parse_network(entry) for entry in trusted_proxies or []
        ]
        self.trust_x_forwarded_for = trust_x_forwarded_for

        if trust_x_forwarded_for and not self.trusted_proxies:
            logger.warning(
                "TRUST_X_FORWARDED_FOR is on without TRUSTED_PROXIES: anyone who "
                "can reach this app directly can choose the address they are "
                "limited by"
            )
        if self.trusted_proxies and not trust_x_forwarded_for:
            logger.warning(
                "TRUSTED_PROXIES has no effect without TRUST_X_FORWARDED_FOR: all "
                "clients behind a proxy share the limit of its address"
            )

    def extract(self, request: Request) -> tuple[str, str]:
        """
        Extract raw IP and normalized IP from request

        Returns tuple of (raw_ip, normalized_ip)
        """
        raw_ip = self._get_client_ip(request)
        normalized_ip = self._normalize_ip(raw_ip)
        return raw_ip, normalized_ip

    def _get_client_ip(self, request: Request) -> str:
        """
        Get client IP address, from X-Forwarded-For if configured

        A server that listens on a unix socket reports no peer. Only
        a local proxy can connect there, so it counts as trusted
        """
        peer = request.client.host if request.client else None
        sent_by_proxy = peer is None or self._is_trusted_proxy(_parse_address(peer))

        if self.trust_x_forwarded_for and (sent_by_proxy or not self.trusted_proxies):
            chain = ",".join(request.headers.getlist("X-Forwarded-For"))
            forwarded = self._parse_x_forwarded_for(chain)
            if forwarded:
                return forwarded

        return peer or UNKNOWN_ADDRESS

    def _parse_x_forwarded_for(self, chain: str) -> str | None:
        """
        Parse X-Forwarded-For header safely

        Every proxy appends the address that contacted it, so the
        chain is read from the right and ends at the first address
        that is not a trusted proxy. An entry that is not an address
        ends it as well: whatever comes before was sent by the client
        """
        client = None

        for entry in reversed(chain.split(",")):
            address = _parse_forwarded_entry(entry)
            if address is None:
                return None

            client = str(address)
            if not self._is_trusted_proxy(address):
                break

        return client

    def _is_trusted_proxy(self, address: IPv4Address | IPv6Address | None) -> bool:
        """
        Check if an address belongs to a trusted proxy
        """
        return address is not None and any(
            address in network for network in self.trusted_proxies
        )

    def _normalize_ip(self, ip_str: str) -> str:
        """
        Normalize IP address for rate limiting

        IPv6 addresses are normalized to their /64 network prefix
        since users typically control entire /64 blocks
        """
        addr = _parse_address(ip_str)
        if addr is None:
            return ip_str

        if isinstance(addr, IPv6Address):
            network = ip_network(
                f"{addr}/{self.ipv6_prefix_length}",
                strict = False,
            )
            return str(network.network_address)

        return str(addr)

    def is_ipv6(self, ip_str: str) -> bool:
        """
        Check if IP string is IPv6
        """
        try:
            addr = ip_address(ip_str)
            return isinstance(addr, IPv6Address)
        except ValueError:
            return False

    def is_private(self, ip_str: str) -> bool:
        """
        Check if IP is a private/internal address
        """
        try:
            addr = ip_address(ip_str)
            return addr.is_private
        except ValueError:
            return False
