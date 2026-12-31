"""
ⒸAngelaMos | 2026
fake_network.py

In-memory DNS, web, and WHOIS servers for the test suite

Stands in for the four dnspython functions that open sockets. Everything
above them stays real: this tool, dnspython's retry and CNAME logic, and the
wire format, because every reply is encoded and decoded again. A UDP reply
over 512 bytes comes back truncated, as it would from a real server. A query
without a timeout fails its test, because a silent server would hold it forever.

It also stands in for the socket under each web request. The request and the
reply are the bytes that a real server would see and send, so redirects, status
codes, and headers go through the real HTTP client. The socket under each WHOIS
query is replaced too, and the real python-whois reads the reply.

A web page or a WHOIS reply can also be an exception, which is raised, or an
event, which keeps the client waiting until it is set. A client that would wait
forever is refused after LONGEST_WAIT, so its test fails and does not hang.

Key exports:
  SYSTEM_RESOLVER - Address that stands in for the resolver in /etc/resolv.conf
  FakeNetwork - Carries queries to scripted servers, records them, and has its own resolv.conf
  answers() - Server that answers from its own records
  delegates() - Server that refers each zone to the servers of that zone
  replies() - Server that sends the same reply to every query
  refused() - Error of a connection to a server that is off
  FakeWeb - Carries web requests to scripted pages and records them
  page() - Bytes of one HTTP reply
  WHOIS_REGISTRY - Server that IANA names for each ending without a script of its own
  SLOW_REPLY - WHOIS reply for company.eu that python-whois takes far too long to read
  WhoisSocket - Carries one WHOIS query to a scripted reply

Connects to:
  conftest.py - installs a FakeNetwork, a FakeWeb, and WHOIS replies for every test
"""

import asyncio
import errno
import http.client
import json
from collections import defaultdict
from collections.abc import Callable
from email import message_from_string
from email.message import Message
from http import HTTPStatus
from io import BytesIO
from threading import Event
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
LONGEST_WAIT = 10.0

IANA_WHOIS = "whois.iana.org"
WHOIS_REGISTRY = "whois.registry.example"
GAP = " " * 10
SLOW_REPLY = (
    f"Domain: company.eu\nTechnical:Name:{GAP}Organisation:{GAP}Language:{GAP}Phone:{GAP}Fax:{GAP}\n"
)

Server = Callable[[dns.message.Message], dns.message.Message | None]
Pages = dict[str, bytes | Exception | Event]
Replies = dict[str, str | Exception | Event]


class Query(NamedTuple):
    """
    One query that reached the fake network
    """
    server: str
    transport: str
    message: dns.message.Message
    timeout: float | None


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
        """
        Send the scripted reply, whatever the query asks for
        """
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
        """
        Answer from the records of the name, or with NXDOMAIN if it has none
        """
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
        """
        Refer to the servers of the zone, or answer with NXDOMAIN if the name is in none
        """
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
    Carries queries to scripted servers, times out elsewhere, and fails a test that never ends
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
        timeout: float | None = None,
        *args: Any,
        **kwargs: Any
    ) -> dns.message.Message:
        """
        Stand in for dns.query.udp
        """
        return self._deliver(Query(where, "udp", q, timeout), UDP_LIMIT)

    def tcp(
        self,
        q: dns.message.Message,
        where: str,
        timeout: float | None = None,
        *args: Any,
        **kwargs: Any
    ) -> dns.message.Message:
        """
        Stand in for dns.query.tcp
        """
        return self._deliver(Query(where, "tcp", q, timeout), TCP_LIMIT)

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
        if query.timeout is None:
            pytest.fail("a query without a timeout waits for a silent server forever")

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


def refused() -> ConnectionRefusedError:
    """
    Build the error of a connection to a server that is off
    """
    return ConnectionRefusedError(errno.ECONNREFUSED, "Connection refused")


def deliver[T](reply: T | Exception | Event) -> T:
    """
    Return a scripted reply, or fail or keep the client waiting if that is what it says
    """
    if isinstance(reply, Event):
        reply.wait(LONGEST_WAIT)
        raise refused()
    if isinstance(reply, Exception):
        raise reply

    return reply


class WebRequest(NamedTuple):
    """
    One request that reached the fake web
    """
    url: str
    headers: Message


def page(
    content: Any,
    status: HTTPStatus = HTTPStatus.OK,
    headers: dict[str,
                  str] | None = None,
) -> bytes:
    """
    Build an HTTP reply that holds a text as it is, or anything else as JSON
    """
    body = content if isinstance(content, str) else json.dumps(content)
    head = [f"HTTP/1.1 {status.value} {status.phrase}"]
    head += [f"{name}: {value}" for name, value in (headers or {}).items()]
    return "\r\n".join([*head, "", body]).encode()


class FakeWeb:
    """
    Carries requests to scripted pages and refuses the connection to any other
    """
    def __init__(self) -> None:
        self.pages: Pages = {}
        self.requests: list[WebRequest] = []
        self.connections: list[http.client.HTTPConnection] = []

    @property
    def urls(self) -> list[str]:
        """
        List what was asked for, in order
        """
        return [request.url for request in self.requests]

    def answer(self, request: WebRequest) -> bytes:
        """
        Record a request and return the bytes of its page
        """
        self.requests.append(request)
        return deliver(self.pages.get(request.url, refused()))


class WebSocket:
    """
    Socket of one web request, connected to the fake web
    """
    def __init__(self, web: FakeWeb, origin: str) -> None:
        self._web = web
        self._origin = origin
        self._reply = b""

    def sendall(self, data: bytes) -> None:
        """
        Stand in for socket.sendall
        """
        request_line, _, headers = data.decode("ascii").partition("\r\n")
        _, path, _ = request_line.split(" ")
        request = WebRequest(f"{self._origin}{path}", message_from_string(headers))
        self._reply = self._web.answer(request)

    def makefile(self, _: str) -> BytesIO:
        """
        Stand in for socket.makefile
        """
        return BytesIO(self._reply)

    def close(self) -> None:
        """
        Stand in for socket.close
        """


class WhoisSocket:
    """
    Socket of one WHOIS query, which gets what is scripted for the server, or else for the name
    """
    def __init__(self, replies: Replies) -> None:
        self._replies = replies
        self._server = ""
        self._unread = b""

    def connect(self, address: tuple[str, int]) -> None:
        """
        Stand in for socket.connect
        """
        self._server, _ = address

    def send(self, data: bytes) -> None:
        """
        Stand in for socket.send, and drop the options that some servers want around the name
        """
        name = data.decode("ascii").split()[-1].removesuffix("/e")
        referral = f"whois: {WHOIS_REGISTRY}\n"
        default = referral if self._server == IANA_WHOIS else refused()
        reply = self._replies.get(self._server, self._replies.get(name, default))
        self._unread = deliver(reply).encode()

    def recv(self, _: int) -> bytes:
        """
        Stand in for socket.recv
        """
        received, self._unread = self._unread, b""
        return received

    def ignore(self, *_: Any) -> None:
        """
        Stand in for the methods that have no part in the reply
        """

    settimeout = close = ignore
