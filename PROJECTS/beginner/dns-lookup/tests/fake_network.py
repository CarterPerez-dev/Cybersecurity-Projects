"""
ⒸAngelaMos | 2026
fake_network.py

In-memory DNS servers for the test suite

Stands in for the four dnspython functions that open sockets. Everything
above them stays real: this tool, dnspython's retry and CNAME logic, and the
wire format, because every reply is encoded and decoded again. A UDP reply
over 512 bytes comes back truncated, as it would from a real server.

Key exports:
  SYSTEM_RESOLVER - Address that stands in for the resolver in /etc/resolv.conf
  FakeNetwork - Carries queries to scripted servers and records them, and holds the
    text that is read in place of /etc/resolv.conf
  answers() - Server that answers from its own records
  delegates() - Server that refers each zone to the servers of that zone
  replies() - Server that sends the same reply to every query

Connects to:
  conftest.py - installs a FakeNetwork for every test
"""

import asyncio
from collections import defaultdict
from collections.abc import Callable
from typing import Any, NamedTuple

import dns.asyncquery
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype
import dns.rrset
import pytest


SYSTEM_RESOLVER = "192.0.2.53"
UDP_LIMIT = 512
TCP_LIMIT = 65535
QUERY_LIMIT = 5000

Server = Callable[[dns.message.Message], dns.message.Message | None]


class Query(NamedTuple):
    """
    One query that reached the fake network
    """
    server: str
    transport: str
    message: dns.message.Message


def parse_records(text: str) -> list[dns.rrset.RRset]:
    """
    Parse records written one per line as name, TTL, class, type, and value
    """
    values: dict[tuple[str, ...], list[str]] = defaultdict(list)
    for line in filter(str.strip, text.splitlines()):
        *key, value = line.split(maxsplit = 4)
        values[tuple(key)].append(value)

    return [
        dns.rrset.from_text(name,
                            int(ttl),
                            rdclass,
                            rdtype,
                            *records)
        for (name, ttl, rdclass, rdtype), records in values.items()
    ]


def replies(
    answer: str = "",
    authority: str = "",
    additional: str = "",
    authoritative: bool = True,
    rcode: dns.rcode.Rcode = dns.rcode.NOERROR,
) -> Server:
    """
    Build a server that sends the same reply to every query
    """
    def respond(query: dns.message.Message) -> dns.message.Message:
        response = dns.message.make_response(query)
        response.set_rcode(rcode)
        response.answer = parse_records(answer)
        response.authority = parse_records(authority)
        response.additional = parse_records(additional)
        if authoritative:
            response.flags |= dns.flags.AA
        return response

    return respond


def answers(records: str, authoritative: bool = False) -> Server:
    """
    Build a server that answers from its own records and knows no other names
    """
    rrsets = parse_records(records)

    def respond(query: dns.message.Message) -> dns.message.Message:
        question = query.question[0]
        owned = [rrset for rrset in rrsets if rrset.name == question.name]
        response = dns.message.make_response(query)
        response.answer = [
            rrset for rrset in owned
            if rrset.rdtype in (question.rdtype, dns.rdatatype.CNAME)
        ]
        if not owned:
            response.set_rcode(dns.rcode.NXDOMAIN)
        if authoritative:
            response.flags |= dns.flags.AA
        return response

    return respond


def delegates(zones: dict[str, dict[str, str | None]]) -> Server:
    """
    Build a server that refers each zone to its servers, with glue where one has an address
    """
    def respond(query: dns.message.Message) -> dns.message.Message | None:
        for zone, servers in zones.items():
            if query.question[0].name.is_subdomain(dns.name.from_text(zone)):
                refer = replies(
                    authority = "\n".join(
                        f"{zone} 300 IN NS {name}" for name in servers
                    ),
                    additional = "\n".join(
                        f"{name} 300 IN A {address}"
                        for name, address in servers.items()
                        if address
                    ),
                    authoritative = False,
                )
                return refer(query)
        return replies(rcode = dns.rcode.NXDOMAIN)(query)

    return respond


class FakeNetwork:
    """
    Carries queries to scripted servers, times out elsewhere, and fails a test that loops
    """
    def __init__(self) -> None:
        self.resolv_conf = f"nameserver {SYSTEM_RESOLVER}"
        self.servers: dict[str, Server] = {}
        self.queries: list[Query] = []
        self.busiest = 0
        self._in_flight = 0

    def udp(
        self,
        q: dns.message.Message,
        where: str,
        *args: Any,
        **kwargs: Any
    ) -> dns.message.Message:
        """
        Stand in for dns.query.udp
        """
        return self._deliver(Query(where, "udp", q), UDP_LIMIT)

    def tcp(
        self,
        q: dns.message.Message,
        where: str,
        *args: Any,
        **kwargs: Any
    ) -> dns.message.Message:
        """
        Stand in for dns.query.tcp
        """
        return self._deliver(Query(where, "tcp", q), TCP_LIMIT)

    async def async_udp(self, *args: Any, **kwargs: Any) -> dns.message.Message:
        """
        Stand in for dns.asyncquery.udp and count the queries in flight
        """
        self._in_flight += 1
        self.busiest = max(self.busiest, self._in_flight)
        try:
            await asyncio.sleep(0)
            return self.udp(*args, **kwargs)
        finally:
            self._in_flight -= 1

    async def async_tcp(self, *args: Any, **kwargs: Any) -> dns.message.Message:
        """
        Stand in for dns.asyncquery.tcp
        """
        return self.tcp(*args, **kwargs)

    def _deliver(self, query: Query, size_limit: int) -> dns.message.Message:
        """
        Hand a query to its server and return the reply as it would arrive
        """
        self.queries.append(query)
        if len(self.queries) > QUERY_LIMIT:
            pytest.fail(
                f"more than {QUERY_LIMIT} queries were sent, so the lookup is looping"
            )

        server = self.servers.get(query.server)
        response = server(query.message) if server else None
        if response is None:
            raise dns.exception.Timeout

        wire = response.to_wire(
            max_size = size_limit,
            prefer_truncation = True,
            want_shuffle = False,
        )
        return dns.message.from_wire(wire, raise_on_truncation = True)
