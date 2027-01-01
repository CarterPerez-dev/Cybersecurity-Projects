"""
ⒸAngelaMos | 2026
test_resolver.py

Tests for DNS resolver functionality

Unit tests cover the data models and enum values. The lookup, reverse, batch,
and trace tests run the real resolver code against scripted servers from
fake_network.py and check the values that come back, so they need no network
access. Async tests use pytest-asyncio.

Tests:
  TestRecordType - enum string values and ALL_RECORD_TYPES membership (PTR excluded)
  TestDNSRecord - dataclass construction including MX priority field
  TestDNSResult - default empty state and record population
  TestCreateResolver - timeout, lifetime, and custom nameserver configuration
  TestParseName - no character of a typed name turns into another one unnoticed
  TestLookup - record values, custom server, and how each kind of failure is reported
  TestReverseLookup - PTR values for IPv4 and IPv6 and failed lookups
  TestTraceDNS - walk from the root, failover, loops, aliases, authority, TCP
  TestBatchLookup - result order, empty list, and the limit on concurrent queries

Connects to:
  resolver.py - calls create_resolver(), parse_name(), lookup(), reverse_lookup(), trace_dns(),
    batch_lookup()
  fake_network.py - scripted servers that the resolver talks to
"""

import errno
import sys
import unicodedata
from contextlib import suppress

import dns.exception
import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype
import idna
import pytest

from dnslookup.resolver import (
    ALL_RECORD_TYPES,
    MAX_CONCURRENT_QUERIES,
    MAX_TRACE_HOPS,
    TRACE_TIMEOUT,
    DNSRecord,
    DNSResult,
    RecordType,
    TraceResult,
    batch_lookup,
    create_resolver,
    lookup,
    parse_name,
    reverse_lookup,
    trace_dns,
)
from tests.fake_network import (
    SYSTEM_RESOLVER,
    FakeNetwork,
    Server,
    answers,
    delegates,
    replies,
)


ROOTS = ("198.41.0.4", "170.247.170.2", "192.33.4.12")
REGISTRY = "192.0.2.1"
NS1 = "192.0.2.11"
NS2 = "192.0.2.12"
CDN = "192.0.2.21"

RECORDS = """
example.com. 300 IN A 203.0.113.10
example.com. 300 IN AAAA 2001:db8::10
example.com. 600 IN MX 10 mail.example.com.
example.com. 86400 IN NS ns1.example.com.
example.com. 300 IN TXT "v=spf1 -all"
example.com. 300 IN SOA ns1.example.com. admin.example.com. 2026010101 7200 3600 1209600 300
www.example.com. 300 IN CNAME example.com.
10.113.0.203.in-addr.arpa. 300 IN PTR host.example.com.
0.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa. 300 IN PTR v6.example.com.
"""
SHOP_NS = "shop.test. 300 IN NS ns1.shop.test."
SHOP_GLUE = f"ns1.shop.test. 300 IN A {NS1}"
SOA_DATA = "300 IN SOA ns1.shop.test. admin.shop.test. 1 7200 3600 1209600 300"
SHOP_SOA = f"shop.test. {SOA_DATA}"
DANGLING_ALIAS = "www.shop.test. 300 IN CNAME gone.cdn.test."
LONG_ANSWER = "\n".join(f"www.shop.test. 300 IN A 203.0.113.{i}" for i in range(50))

NO_NAMESERVER = "# no nameserver is configured on this machine\n"
NO_SYSTEM_SERVER = "No system DNS server is configured: no nameservers"

EMOJI = "\N{HOT BEVERAGE}"
EMOJI_OF_UNICODE_17 = "\U0001faea"
INTERNATIONAL_NAMES = [
    ("faß.example",
     "xn--fa-hia.example."),
    ("FA\N{LATIN CAPITAL LETTER SHARP S}.example",
     "xn--fa-hia.example."),
    ("βόλος.example",
     "xn--nxasmm1c.example."),
    ("_dmarc.faß.example",
     "_dmarc.xn--fa-hia.example."),
    ("_faß.example",
     "xn--_fa-7ka.example."),
    ("bücher.example",
     "xn--bcher-kva.example."),
    ("\N{FULLWIDTH LATIN CAPITAL LETTER B}ücher.example",
     "xn--bcher-kva.example."),
    ("a\N{MONGOLIAN TODO SOFT HYPHEN}b.example",
     "xn--ab-h0o.example."),
    (f"{EMOJI}.example",
     "xn--53h.example."),
    (f"{EMOJI}\N{VARIATION SELECTOR-16}.example",
     "xn--53h.example."),
    (f"{EMOJI_OF_UNICODE_17}.example",
     "xn--c39h.example."),
    (
        "1\N{VARIATION SELECTOR-16}\N{COMBINING ENCLOSING KEYCAP}.example",
        "xn--1-2sn.example."
    ),
    ("I\N{HEAVY BLACK HEART}NY.example",
     "xn--iny-4r6a.example."),
    (f"café-{EMOJI}.example",
     "xn--caf--dpa1128c.example."),
    (f"FA\N{LATIN CAPITAL LETTER SHARP S}{EMOJI}.example",
     "xn--fa-hia8129a.example."),
    (f"faß.{EMOJI}.example",
     "xn--fa-hia.xn--53h.example."),
    (f"{EMOJI}\N{CHEROKEE LETTER TSA}.example",
     "xn--2be924g.example."),
    (
        f"\N{HEBREW LETTER ALEF}{EMOJI}\N{HEBREW LETTER ALEF}.example",
        "xn--4dba698v.example."
    ),
    ("_dmarc.example.com",
     "_dmarc.example.com."),
]
NAMES_THAT_WOULD_CHANGE = [
    (
        f"{EMOJI}\N{TRADE MARK SIGN}.example",
        f"'{EMOJI}\N{TRADE MARK SIGN}' would turn into '{EMOJI}tm'"
    ),
    ("exam\N{NO-BREAK SPACE}ple.example",
     r"'exam\xa0ple' would turn into 'exam ple'"),
    ("½.example",
     "'½' would turn into '1\N{FRACTION SLASH}2'"),
    ("-\N{KELVIN SIGN}.example",
     "'-\N{KELVIN SIGN}' would turn into '-k'"),
    ("a\N{ZERO WIDTH JOINER}b.example",
     r"'a\u200db' has an invisible character in it"),
    (
        "a\N{ZERO WIDTH NON-JOINER}b.example",
        r"'a\u200cb' has an invisible character in it"
    ),
    ("xn--bücher-kva.example",
     "'xn--bücher-kva' starts with xn-- and is not encoded"),
    (f"XN--{EMOJI}.example",
     f"'XN--{EMOJI}' starts with xn-- and is not encoded"),
]
NAMES_THAT_BROWSERS_REFUSE = [
    "a\N{RIGHT-TO-LEFT OVERRIDE}b.example",
    "a\N{HEBREW LETTER ALEF}.example",
    f"{EMOJI}\N{HEBREW LETTER ALEF}.example",
    f"{EMOJI}\N{ARABIC LETTER ALEF}.example",
    f"{EMOJI}\N{ARABIC-INDIC DIGIT ONE}.example",
    f"\N{COMBINING ACUTE ACCENT}{EMOJI}.example",
]
NAMES_WITH_ESCAPE_CODES = [
    (r"b\252cher.example",
     r"b\252cher.example."),
    (r"a\046b\127.ü.example",
     r"a\.b\127.xn--tda.example."),
    (r"a\\252.ü.example",
     r"a\\252.xn--tda.example."),
    (r"\²a.ü.example",
     "2a.xn--tda.example."),
]
NOT_ASSIGNED = ("Cn", "Co", "Cs")
FIRST_AFTER_ASCII = 0x80
CHARACTERS_PER_LABEL = 16


def name_on_the_wire(name: str) -> str | None:
    """
    Read back the name that a query would hold, unless the typed one is refused
    """
    with suppress(dns.exception.DNSException):
        return parse_name(name).to_unicode(omit_final_dot = True)

    return None


def changed_characters(before: str, after: str) -> dict[str, str]:
    """
    Find every character that goes out as another one between two texts, and the name it leads to
    """
    codes = range(FIRST_AFTER_ASCII, sys.maxunicode + 1)
    assigned = [
        char for char in map(chr, codes)
        if unicodedata.category(char) not in NOT_ASSIGNED
    ]
    pending = [
        "".join(assigned[i : i + CHARACTERS_PER_LABEL])
        for i in range(0, len(assigned), CHARACTERS_PER_LABEL)
    ]
    changed = {}
    while pending:
        characters = pending.pop()
        name = f"{before}{characters}{after}"
        sent = name_on_the_wire(name)
        if sent == name:
            continue
        if len(characters) > 1:
            half = len(characters) // 2
            pending += [characters[: half], characters[half :]]
        elif sent is not None:
            changed[characters] = sent

    return changed


def unreachable(query: dns.message.Message) -> None:
    """
    Stand in for a server on a network that this machine has no route to
    """
    raise OSError(errno.ENETUNREACH, "Network is unreachable")


def hangs_up() -> Server:
    """
    Build a server that truncates its reply over UDP and closes the connection over TCP
    """
    truncate = replies(answer = LONG_ANSWER)
    asked: list[dns.message.Message] = []

    def respond(query: dns.message.Message) -> dns.message.Message | None:
        """
        Send a long reply to a new query, and hang up on one that comes again
        """
        if query in asked:
            raise EOFError("EOF")
        asked.append(query)
        return truncate(query)

    return respond


class TestRecordType:
    """
    Tests for RecordType enum
    """
    def test_all_record_types_exist(self) -> None:
        """
        Each RecordType member matches its expected string value
        """
        assert RecordType.A == "A"
        assert RecordType.AAAA == "AAAA"
        assert RecordType.MX == "MX"
        assert RecordType.NS == "NS"
        assert RecordType.TXT == "TXT"
        assert RecordType.CNAME == "CNAME"
        assert RecordType.SOA == "SOA"
        assert RecordType.PTR == "PTR"

    def test_all_record_types_list(self) -> None:
        """
        ALL_RECORD_TYPES has exactly 7 entries and excludes PTR
        """
        assert len(ALL_RECORD_TYPES) == 7
        assert RecordType.PTR not in ALL_RECORD_TYPES


class TestDNSRecord:
    """
    Tests for DNSRecord dataclass
    """
    def test_create_basic_record(self) -> None:
        """
        A record is created with correct type, value, TTL, and no priority
        """
        record = DNSRecord(
            record_type = RecordType.A,
            value = "93.184.216.34",
            ttl = 3600,
        )
        assert record.record_type == RecordType.A
        assert record.value == "93.184.216.34"
        assert record.ttl == 3600
        assert record.priority is None

    def test_create_mx_record_with_priority(self) -> None:
        """
        MX record stores the priority value alongside the mail server
        """
        record = DNSRecord(
            record_type = RecordType.MX,
            value = "mail.example.com",
            ttl = 86400,
            priority = 10,
        )
        assert record.record_type == RecordType.MX
        assert record.priority == 10


class TestDNSResult:
    """
    Tests for DNSResult dataclass
    """
    def test_create_empty_result(self) -> None:
        """
        DNSResult initializes with empty records, errors, zero timing, and no nameserver
        """
        result = DNSResult(domain = "example.com")
        assert result.domain == "example.com"
        assert result.records == []
        assert result.errors == []
        assert result.query_time_ms == 0.0
        assert result.nameserver is None

    def test_result_with_records(self) -> None:
        """
        DNSResult correctly stores records and query timing when provided
        """
        record = DNSRecord(RecordType.A, "1.2.3.4", 3600)
        result = DNSResult(
            domain = "example.com",
            records = [record],
            query_time_ms = 45.5,
        )
        assert len(result.records) == 1
        assert result.query_time_ms == 45.5


class TestCreateResolver:
    """
    Tests for create_resolver function
    """
    def test_default_resolver(self) -> None:
        """
        Default resolver uses 5s timeout and 10s lifetime
        """
        resolver = create_resolver()
        assert resolver.timeout == 5.0
        assert resolver.lifetime == 10.0

    def test_custom_nameserver(self) -> None:
        """
        Resolver uses the provided nameserver IP when one is given
        """
        resolver = create_resolver(nameserver = "8.8.8.8")
        assert "8.8.8.8" in resolver.nameservers

    def test_custom_nameserver_replaces_the_system_configuration(
        self,
        network: FakeNetwork
    ) -> None:
        """
        The given server is the only one, even if the system has none to replace
        """
        network.resolv_conf = NO_NAMESERVER
        resolver = create_resolver(nameserver = "192.0.2.99")
        assert resolver.nameservers == ["192.0.2.99"]

    def test_custom_timeout(self) -> None:
        """
        Resolver sets lifetime to double the provided timeout value
        """
        resolver = create_resolver(timeout = 10.0)
        assert resolver.timeout == 10.0
        assert resolver.lifetime == 20.0


class TestParseName:
    """
    Tests with every character that a typed name can hold
    """
    def test_character_between_letters_is_only_changed_by_idna_2008(self) -> None:
        """
        A character that the standard has no form for is sent as it was typed or not at all
        """
        for char, sent in changed_characters("a", "b").items():
            assert sent == idna.decode(idna.encode(f"a{char}b", uts46 = True))

    def test_character_beside_an_emoji_is_not_changed(self) -> None:
        """
        Only a capital letter becomes small, and what is no letter anywhere else is none here
        """
        for char, sent in changed_characters(EMOJI, EMOJI).items():
            between_letters = idna.encode(f"a{char}b", uts46 = True)
            typed = {b"ab": "", b"a.b": "."}.get(between_letters, char)
            assert sent.lower() == f"{EMOJI}{typed}{EMOJI}".lower()

    def test_at_sign_alone_is_not_the_root(self) -> None:
        """
        It stands for the zone in a zone file, and a list of domains can come from one
        """
        assert parse_name("@").to_text() == r"\@."


class TestLookup:
    """
    Tests for forward DNS lookup
    """
    async def test_lookup_returns_the_value_of_every_type(
        self,
        network: FakeNetwork
    ) -> None:
        """
        Each record type comes back with its own value, TTL, and priority
        """
        network.servers[SYSTEM_RESOLVER] = answers(RECORDS)
        result = await lookup("example.com")
        assert result.records == [
            DNSRecord(RecordType.A,
                      "203.0.113.10",
                      300),
            DNSRecord(RecordType.AAAA,
                      "2001:db8::10",
                      300),
            DNSRecord(RecordType.MX,
                      "mail.example.com",
                      600,
                      priority = 10),
            DNSRecord(RecordType.NS,
                      "ns1.example.com",
                      86400),
            DNSRecord(RecordType.TXT,
                      '"v=spf1 -all"',
                      300),
            DNSRecord(RecordType.SOA,
                      "NS: ns1.example.com, Serial: 2026010101",
                      300),
        ]
        assert result.errors == []
        assert result.query_time_ms > 0

    async def test_lookup_returns_the_alias_target(self, network: FakeNetwork) -> None:
        """
        A CNAME query returns the name the alias points to
        """
        network.servers[SYSTEM_RESOLVER] = answers(RECORDS)
        result = await lookup("www.example.com", [RecordType.CNAME])
        assert result.records == [DNSRecord(RecordType.CNAME, "example.com", 300)]

    async def test_lookup_with_custom_server(self, network: FakeNetwork) -> None:
        """
        Only the given nameserver is asked and the result names it
        """
        network.servers["192.0.2.99"] = answers("example.com. 60 IN A 203.0.113.99")
        result = await lookup("example.com", [RecordType.A], nameserver = "192.0.2.99")
        assert result.records == [DNSRecord(RecordType.A, "203.0.113.99", 60)]
        assert result.nameserver == "192.0.2.99"
        assert {query.server for query in network.queries} == {"192.0.2.99"}

    async def test_missing_system_server_is_one_error(
        self,
        network: FakeNetwork
    ) -> None:
        """
        A machine without a DNS server gets a reason, and every type counts as failed
        """
        network.resolv_conf = NO_NAMESERVER
        result = await lookup("example.com", [RecordType.A, RecordType.MX])
        assert result.errors == [NO_SYSTEM_SERVER]
        assert result.failed_types == [RecordType.A, RecordType.MX]

    @pytest.mark.parametrize(("domain", "queried"), INTERNATIONAL_NAMES)
    async def test_international_name_is_queried_as_a_browser_would(
        self,
        network: FakeNetwork,
        domain: str,
        queried: str
    ) -> None:
        """
        The name on the wire is the one that was typed and not a similar one
        """
        await lookup(domain, [RecordType.A], timeout = 0.01)
        names = {query.message.question[0].name.to_text() for query in network.queries}
        assert names == {queried}

    @pytest.mark.parametrize(("domain", "reason"), NAMES_THAT_WOULD_CHANGE)
    async def test_name_that_cannot_be_sent_as_typed_is_refused(
        self,
        network: FakeNetwork,
        domain: str,
        reason: str
    ) -> None:
        """
        The error says what is in the way, and nothing is sent
        """
        result = await lookup(domain, [RecordType.A], timeout = 0.01)
        assert result.errors == [f"IDNA processing exception: {reason}"]
        assert network.queries == []

    @pytest.mark.parametrize("domain", NAMES_THAT_BROWSERS_REFUSE)
    async def test_name_that_no_browser_opens_is_refused(
        self,
        network: FakeNetwork,
        domain: str
    ) -> None:
        """
        A name that would be shown in another order than it is sent is no name to ask for
        """
        result = await lookup(domain, [RecordType.A], timeout = 0.01)
        assert len(result.errors) == 1
        assert result.errors[0].startswith("IDNA processing exception: ")
        assert network.queries == []

    @pytest.mark.parametrize(("domain", "queried"), NAMES_WITH_ESCAPE_CODES)
    async def test_escape_code_is_the_byte_that_it_names(
        self,
        network: FakeNetwork,
        domain: str,
        queried: str
    ) -> None:
        """
        A name can be pasted back in as the tool shows it, and other letters do not change that
        """
        await lookup(domain, [RecordType.A], timeout = 0.01)
        names = {query.message.question[0].name.to_text() for query in network.queries}
        assert names == {queried}

    @pytest.mark.parametrize(
        "domain",
        [
            "bad..name",
            r"\999.example",
            f"{'a' * 64}.example",
            rf"b\252cher.{EMOJI}.example",
            r"a\032\252ü.example",
            rf"{EMOJI}\\\199.example",
        ]
    )
    async def test_invalid_name_is_one_error(
        self,
        network: FakeNetwork,
        domain: str
    ) -> None:
        """
        A name that no query can hold is reported once and not per record type
        """
        result = await lookup(domain)
        assert len(result.errors) == 1
        assert result.failed_types == ALL_RECORD_TYPES
        assert network.queries == []

    @pytest.mark.parametrize(
        ("record_type",
         "data",
         "value"),
        [
            (RecordType.MX,
             "0 .",
             "."),
            (RecordType.NS,
             ".",
             "."),
            (RecordType.CNAME,
             ".",
             "."),
            (
                RecordType.SOA,
                ". admin.example.com. 1 7200 3600 1209600 300",
                "NS: ., Serial: 1"
            ),
        ],
    )
    async def test_root_name_is_a_dot(
        self,
        network: FakeNetwork,
        record_type: RecordType,
        data: str,
        value: str
    ) -> None:
        """
        A record that points at the root, such as a null MX, never has an empty value
        """
        network.servers[SYSTEM_RESOLVER] = answers(
            f"example.com. 300 IN {record_type} {data}"
        )
        result = await lookup("example.com", [record_type])
        assert [record.value for record in result.records] == [value]

    async def test_nonexistent_domain_is_one_error(self, network: FakeNetwork) -> None:
        """
        NXDOMAIN concerns the name, so it is reported once and not per record type
        """
        network.servers[SYSTEM_RESOLVER] = answers(RECORDS)
        result = await lookup("missing.example.com")
        assert result.records == []
        assert result.errors == [
            "The DNS query name does not exist: missing.example.com."
        ]

    async def test_dangling_alias_names_the_missing_target(
        self,
        network: FakeNetwork
    ) -> None:
        """
        NXDOMAIN is about the end of an alias, so the typed name is not called missing
        """
        alias = replies(answer = DANGLING_ALIAS)
        missing = replies(answer = DANGLING_ALIAS, rcode = dns.rcode.NXDOMAIN)

        def follow_alias(query: dns.message.Message) -> dns.message.Message | None:
            asked_for_alias = query.question[0].rdtype == dns.rdatatype.CNAME
            return alias(query) if asked_for_alias else missing(query)

        network.servers[SYSTEM_RESOLVER] = follow_alias
        result = await lookup("www.shop.test")
        assert result.records == [DNSRecord(RecordType.CNAME, "gone.cdn.test", 300)]
        assert result.errors == ["The CNAME target does not exist: gone.cdn.test."]

    @pytest.mark.parametrize(
        "server",
        [
            replies(authoritative = False),
            replies(authority = SHOP_SOA,
                    authoritative = False),
            replies(authority = f"{SHOP_SOA}\n{SHOP_NS}",
                    authoritative = False),
            replies(authority = SHOP_NS),
        ],
        ids = ["empty",
               "soa",
               "soa and ns",
               "authoritative"],
    )
    async def test_missing_record_type_is_not_an_error(
        self,
        network: FakeNetwork,
        server: Server
    ) -> None:
        """
        A name without the requested type has no records and no errors
        """
        network.servers[SYSTEM_RESOLVER] = server
        result = await lookup("shop.test", [RecordType.MX])
        assert result.records == []
        assert result.errors == []

    @pytest.mark.parametrize("zone", ["shop.test.", "."], ids = ["down", "up"])
    async def test_referral_is_an_error(self, network: FakeNetwork, zone: str) -> None:
        """
        A server that only names other servers does not say that a record is missing
        """
        network.servers["192.0.2.99"] = delegates({zone: {"ns1.shop.test.": NS1}})
        result = await lookup(
            "www.shop.test",
            [RecordType.A],
            nameserver = "192.0.2.99"
        )
        assert result.records == []
        assert result.errors == ["A: The server only refers to other servers"]
        assert result.failed_types == [RecordType.A]

    @pytest.mark.parametrize("rcode", [dns.rcode.SERVFAIL, dns.rcode.REFUSED])
    async def test_server_failure_is_an_error(
        self,
        network: FakeNetwork,
        rcode: dns.rcode.Rcode
    ) -> None:
        """
        A server that cannot answer is reported with the reason it gave
        """
        network.servers[SYSTEM_RESOLVER] = replies(rcode = rcode)
        result = await lookup("example.com", [RecordType.A])
        assert result.records == []
        assert len(result.errors) == 1
        assert result.errors[0].startswith("A: ")
        assert dns.rcode.to_text(rcode) in result.errors[0]

    @pytest.mark.parametrize("timeout", [0.01, 0, -1])
    async def test_timeout_is_an_error(self, timeout: float) -> None:
        """
        A lookup that ran out of time is reported and not taken for a missing record
        """
        result = await lookup("example.com", [RecordType.A], timeout = timeout)
        assert result.records == []
        assert len(result.errors) == 1
        assert "lifetime expired" in result.errors[0]

    async def test_partial_failure_keeps_the_records(
        self,
        network: FakeNetwork
    ) -> None:
        """
        One failing record type does not hide the types that were answered
        """
        healthy = answers(RECORDS)
        failing = replies(rcode = dns.rcode.SERVFAIL)

        def answer_a_only(query: dns.message.Message) -> dns.message.Message | None:
            asked_for_a = query.question[0].rdtype == dns.rdatatype.A
            return healthy(query) if asked_for_a else failing(query)

        network.servers[SYSTEM_RESOLVER] = answer_a_only
        result = await lookup("example.com", [RecordType.A, RecordType.MX])
        assert [record.value for record in result.records] == ["203.0.113.10"]
        assert len(result.errors) == 1
        assert result.errors[0].startswith("MX: ")


class TestReverseLookup:
    """
    Tests for reverse DNS lookup
    """
    @pytest.mark.parametrize(
        ("address",
         "hostname"),
        [("203.0.113.10",
          "host.example.com"),
         ("2001:db8::10",
          "v6.example.com")],
    )
    async def test_reverse_lookup_returns_the_hostname(
        self,
        network: FakeNetwork,
        address: str,
        hostname: str
    ) -> None:
        """
        An address resolves to the hostname in its PTR record
        """
        network.servers[SYSTEM_RESOLVER] = answers(RECORDS)
        result = await reverse_lookup(address)
        assert result.domain == address
        assert result.records == [DNSRecord(RecordType.PTR, hostname, 300)]
        assert result.errors == []
        assert result.query_time_ms > 0

    @pytest.mark.parametrize(
        "server",
        [answers(RECORDS),
         replies()],
        ids = ["no such name",
               "no record"]
    )
    async def test_address_without_a_name(
        self,
        network: FakeNetwork,
        server: Server
    ) -> None:
        """
        An address that has no PTR record says so
        """
        network.servers[SYSTEM_RESOLVER] = server
        result = await reverse_lookup("203.0.113.99")
        assert result.errors == ["No PTR record found"]

    async def test_referral_is_not_a_missing_record(self, network: FakeNetwork) -> None:
        """
        A server that only names other servers does not know whether there is a hostname
        """
        network.servers["192.0.2.99"] = delegates({"arpa.": {"ns.example.": NS1}})
        result = await reverse_lookup("203.0.113.10", nameserver = "192.0.2.99")
        assert result.errors == ["The server only refers to other servers"]

    async def test_server_failure_keeps_its_reason(self, network: FakeNetwork) -> None:
        """
        A failed lookup names the reason and does not claim the record is missing
        """
        network.servers[SYSTEM_RESOLVER] = replies(rcode = dns.rcode.SERVFAIL)
        result = await reverse_lookup("203.0.113.10")
        assert len(result.errors) == 1
        assert "SERVFAIL" in result.errors[0]

    async def test_custom_server_needs_no_system_server(
        self,
        network: FakeNetwork
    ) -> None:
        """
        The given server is asked on a machine that has none of its own
        """
        network.resolv_conf = NO_NAMESERVER
        network.servers["192.0.2.99"] = answers(RECORDS)
        result = await reverse_lookup("203.0.113.10", nameserver = "192.0.2.99")
        assert [record.value for record in result.records] == ["host.example.com"]
        assert result.nameserver == "192.0.2.99"

    async def test_missing_system_server_is_an_error(
        self,
        network: FakeNetwork
    ) -> None:
        """
        A machine without a DNS server gets a reason
        """
        network.resolv_conf = NO_NAMESERVER
        result = await reverse_lookup("203.0.113.10")
        assert result.errors == [NO_SYSTEM_SERVER]

    async def test_root_name_is_a_dot(self, network: FakeNetwork) -> None:
        """
        A PTR record that points at the root does not become an empty hostname
        """
        network.servers[SYSTEM_RESOLVER] = answers(
            "10.113.0.203.in-addr.arpa. 300 IN PTR ."
        )
        result = await reverse_lookup("203.0.113.10")
        assert [record.value for record in result.records] == ["."]


class TestTraceDNS:
    """
    Tests for DNS trace functionality
    """
    @pytest.fixture(autouse = True)
    def hierarchy(self, network: FakeNetwork) -> None:
        """
        Script the root, the test. registry, and two healthy zones below it
        """
        for address in ROOTS:
            network.servers[address] = delegates({"test.": {"ns.nic.test.": REGISTRY}})
        network.servers[REGISTRY] = delegates(
            {
                "shop.test.": {
                    "ns1.shop.test.": NS1,
                    "ns2.shop.test.": NS2
                },
                "cdn.test.": {
                    "ns1.cdn.test.": CDN
                },
            }
        )
        shop = answers("www.shop.test. 300 IN A 203.0.113.50", authoritative = True)
        network.servers[NS1] = shop
        network.servers[NS2] = shop
        network.servers[CDN] = answers(
            "edge.cdn.test. 60 IN A 203.0.113.99",
            authoritative = True
        )

    def test_trace_result_structure(self) -> None:
        """
        TraceResult initializes with empty hops, no final answer, and no error
        """
        result = TraceResult(domain = "example.com")
        assert result.domain == "example.com"
        assert result.hops == []
        assert result.final_answer is None
        assert result.error is None

    def test_trace_visits_each_level_once(self) -> None:
        """
        A healthy trace records one hop per zone and ends with the address
        """
        result = trace_dns("www.shop.test")
        assert [(hop.zone,
                 hop.server,
                 hop.server_ip) for hop in result.hops] == [
                     (".",
                      "a.root-servers.net",
                      ROOTS[0]),
                     ("test",
                      "ns.nic.test",
                      REGISTRY),
                     ("shop.test",
                      "ns1.shop.test",
                      NS1),
                 ]
        assert [hop.response for hop in result.hops] == [
            "Referred to test servers",
            "Referred to shop.test servers",
            "A: 203.0.113.50",
        ]
        assert result.final_answer == "203.0.113.50"
        assert result.error is None

    @pytest.mark.parametrize(
        ("broken",
         "reason"),
        [
            (lambda query: None,
             "The DNS operation timed out."),
            (replies(rcode = dns.rcode.REFUSED),
             "REFUSED"),
            (replies(rcode = dns.rcode.SERVFAIL),
             "SERVFAIL"),
            (unreachable,
             "Network is unreachable"),
            (hangs_up(),
             "EOF"),
            (replies(authority = SHOP_NS),
             "no usable referral"),
            (replies(authoritative = False),
             "no usable referral"),
            (replies(authority = f". {SOA_DATA}"),
             "zone '.'"),
            (
                replies(authority = f"parking.example. {SOA_DATA}"),
                "zone 'parking.example'"
            ),
            (
                replies(authority = f"other.shop.test. {SOA_DATA}"),
                "zone 'other.shop.test'"
            ),
            (
                replies(authority = f". {SOA_DATA}",
                        rcode = dns.rcode.NXDOMAIN),
                "zone '.'"
            ),
        ],
        ids = [
            "silent",
            "refused",
            "servfail",
            "unreachable",
            "hangs up",
            "lame",
            "empty without authority",
            "denies for the root",
            "denies for an unrelated zone",
            "denies for a sibling zone",
            "nxdomain for the root",
        ],
    )
    def test_next_server_is_asked_when_one_fails(
        self,
        network: FakeNetwork,
        broken: Server,
        reason: str
    ) -> None:
        """
        One bad nameserver is recorded as a hop and the zone's next one answers
        """
        network.servers[NS1] = broken
        result = trace_dns("www.shop.test")
        assert [hop.server
                for hop in result.hops[2 :]] == ["ns1.shop.test",
                                                 "ns2.shop.test"]
        assert reason in result.hops[2].response
        assert result.final_answer == "203.0.113.50"
        assert result.error is None

    def test_next_root_server_is_asked_when_one_fails(
        self,
        network: FakeNetwork
    ) -> None:
        """
        A trace survives an unreachable first root server
        """
        del network.servers[ROOTS[0]]
        result = trace_dns("www.shop.test")
        assert [hop.server_ip for hop in result.hops[: 2]] == [ROOTS[0], ROOTS[1]]
        assert result.final_answer == "203.0.113.50"

    def test_trace_fails_when_no_server_answers(self, network: FakeNetwork) -> None:
        """
        The error names the zone and every server that was tried has its own hop
        """
        del network.servers[NS1], network.servers[NS2]
        result = trace_dns("www.shop.test")
        assert result.final_answer is None
        assert result.error == "No usable reply from any nameserver of zone 'shop.test'"
        assert [hop.server
                for hop in result.hops[2 :]] == ["ns1.shop.test",
                                                 "ns2.shop.test"]

    @pytest.mark.parametrize(
        "owner",
        ["shop.test.",
         ".",
         "test.",
         "other.test.",
         "sibling.shop.test."],
        ids = ["itself",
               "root",
               "parent",
               "unrelated",
               "sibling"],
    )
    def test_referral_that_leads_nowhere_ends_the_trace(
        self,
        network: FakeNetwork,
        owner: str
    ) -> None:
        """
        A server may only refer closer to the name, so no referral can cause a loop
        """
        lame = replies(
            authority = f"{owner} 300 IN NS ns1.shop.test.",
            additional = SHOP_GLUE,
            authoritative = False,
        )
        network.servers[NS1] = lame
        network.servers[NS2] = lame
        result = trace_dns("www.shop.test")
        assert result.error == "No usable reply from any nameserver of zone 'shop.test'"
        assert len(network.queries) == 4

    @pytest.mark.parametrize(
        "authority",
        [f"{SHOP_SOA}\n{SHOP_NS}",
         SHOP_SOA,
         ""],
        ids = ["soa and ns",
               "soa",
               "empty"],
    )
    def test_missing_record_type_is_reported(
        self,
        network: FakeNetwork,
        authority: str
    ) -> None:
        """
        All three NODATA replies of RFC 2308 mean the name exists without this type
        """
        network.servers[NS1] = replies(authority = authority, additional = SHOP_GLUE)
        result = trace_dns("www.shop.test", "MX")
        assert result.error == "www.shop.test exists but has no MX record"
        assert result.final_answer is None
        assert result.hops[-1].server == "ns1.shop.test"
        assert result.hops[-1].response == "No MX record"
        assert len(network.queries) == 3

    def test_zone_below_the_current_one_may_deny(self, network: FakeNetwork) -> None:
        """
        A server that also holds the child zone sends the SOA record of the child
        """
        network.servers[NS1] = replies(authority = f"www.shop.test. {SOA_DATA}")
        result = trace_dns("www.shop.test")
        assert result.error == "www.shop.test exists but has no A record"
        assert result.hops[-1].server == "ns1.shop.test"

    def test_nonexistent_name_is_reported(self) -> None:
        """
        NXDOMAIN ends the trace at the server that said so
        """
        result = trace_dns("missing.shop.test")
        assert result.error == "missing.shop.test does not exist (NXDOMAIN)"
        assert result.hops[-1].server == "ns1.shop.test"
        assert result.hops[-1].response == "NXDOMAIN"

    def test_only_the_requested_record_is_the_answer(
        self,
        network: FakeNetwork
    ) -> None:
        """
        A server can send records of other names and types along, in any order
        """
        network.servers[NS1] = replies(
            answer = """
            mail.shop.test. 300 IN A 203.0.113.52
            www.shop.test. 300 IN TXT "v=spf1 -all"
            www.shop.test. 300 IN A 203.0.113.51
            """
        )
        assert trace_dns("www.shop.test").final_answer == "203.0.113.51"

    def test_only_nameservers_are_a_referral(self, network: FakeNetwork) -> None:
        """
        The registry of a signed zone can send a DS record along, which names no server
        """
        network.servers[REGISTRY] = replies(
            authority = f"shop.test. 300 IN DS 12345 13 2 {'AB' * 32}\n{SHOP_NS}",
            additional = SHOP_GLUE,
            authoritative = False,
        )
        assert trace_dns("www.shop.test").final_answer == "203.0.113.50"

    def test_answer_counts_whatever_comes_with_it(self, network: FakeNetwork) -> None:
        """
        Only a denial has to prove with its SOA record that it is about this zone
        """
        network.servers[NS1] = replies(
            answer = "www.shop.test. 300 IN A 203.0.113.51",
            authority = f"parking.example. {SOA_DATA}",
        )
        result = trace_dns("www.shop.test")
        assert result.final_answer == "203.0.113.51"

    def test_alias_is_traced_to_its_address(self, network: FakeNetwork) -> None:
        """
        A CNAME into another zone starts a second walk that ends at the address
        """
        network.servers[NS1] = answers(
            "www.shop.test. 300 IN CNAME edge.cdn.test.",
            authoritative = True
        )
        result = trace_dns("www.shop.test")
        assert [hop.zone for hop in result.hops] == [
            ".",
            "test",
            "shop.test",
            ".",
            "test",
            "cdn.test",
        ]
        assert result.hops[2].response == "CNAME: edge.cdn.test"
        assert result.final_answer == "203.0.113.99"
        assert result.error is None

    def test_alias_inside_the_zone_needs_no_second_walk(
        self,
        network: FakeNetwork
    ) -> None:
        """
        An alias answered in full by the zone's own server ends the trace there
        """
        network.servers[NS1] = replies(
            answer = """
            www.shop.test. 300 IN CNAME web.shop.test.
            web.shop.test. 300 IN A 203.0.113.51
            """
        )
        result = trace_dns("www.shop.test")
        assert len(result.hops) == 3
        assert result.final_answer == "203.0.113.51"

    def test_address_from_outside_the_zone_is_not_trusted(
        self,
        network: FakeNetwork
    ) -> None:
        """
        A server cannot supply the address of a name that another zone owns
        """
        network.servers[NS1] = replies(
            answer = """
            www.shop.test. 300 IN CNAME edge.cdn.test.
            edge.cdn.test. 300 IN A 198.51.100.66
            """
        )
        result = trace_dns("www.shop.test")
        assert result.final_answer == "203.0.113.99"

    @pytest.mark.parametrize(
        ("domain",
         "repeated",
         "queries"),
        [
            ("a.shop.test",
             "a.shop.test",
             6),
            ("www.shop.test",
             "b.cdn.test",
             9),
        ],
        ids = ["from the start",
               "further on"],
    )
    def test_alias_loop_ends_with_an_error(
        self,
        network: FakeNetwork,
        domain: str,
        repeated: str,
        queries: int
    ) -> None:
        """
        Two aliases that point at each other never produce an answer
        """
        network.servers[NS1] = answers(
            """
            www.shop.test. 300 IN CNAME b.cdn.test.
            a.shop.test. 300 IN CNAME b.cdn.test.
            """,
            authoritative = True
        )
        network.servers[CDN] = answers(
            "b.cdn.test. 300 IN CNAME a.shop.test.",
            authoritative = True
        )
        result = trace_dns(domain)
        assert result.final_answer is None
        assert result.error == f"CNAME loop: {repeated} leads back to itself"
        assert len(network.queries) == queries

    def test_endless_alias_chain_is_cut_off(self, network: FakeNetwork) -> None:
        """
        A chain that always points at a new name cannot keep the trace running
        """
        def next_alias(query: dns.message.Message) -> dns.message.Message | None:
            name = query.question[0].name.to_text()
            return replies(answer = f"{name} 300 IN CNAME x{name}")(query)

        network.servers[NS1] = next_alias
        result = trace_dns("www.shop.test")
        assert result.final_answer is None
        assert result.error == f"Gave up after asking {MAX_TRACE_HOPS} servers"
        assert len(network.queries) == MAX_TRACE_HOPS

    def test_long_list_of_dead_servers_is_cut_off(self, network: FakeNetwork) -> None:
        """
        A zone that lists hundreds of silent servers cannot keep the trace running
        """
        network.servers[REGISTRY] = delegates(
            {
                "shop.test.": {
                    f"ns{i}.shop.test.": f"198.51.100.{i}"
                    for i in range(200)
                }
            }
        )
        result = trace_dns("www.shop.test")
        assert result.error == f"Gave up after asking {MAX_TRACE_HOPS} servers"
        assert len(result.hops) == MAX_TRACE_HOPS

    @pytest.mark.parametrize("authoritative", [True, False])
    def test_authority_comes_from_the_reply(
        self,
        network: FakeNetwork,
        authoritative: bool
    ) -> None:
        """
        An answer counts as authoritative only when the server sets the AA bit
        """
        network.servers[ROOTS[0]] = replies(
            answer = "www.shop.test. 60 IN A 198.51.100.66",
            authoritative = authoritative,
        )
        result = trace_dns("www.shop.test")
        assert len(result.hops) == 1
        assert result.hops[0].is_authoritative is authoritative
        assert ("not authoritative" in result.hops[0].response) is not authoritative

    @pytest.mark.parametrize(
        "authority",
        [
            f"parking.example. {SOA_DATA}",
            SHOP_NS,
            "www.shop.test. 300 IN NS ns1.www.shop.test."
        ],
        ids = ["lame for the zone",
               "lame without a referral",
               "referral"],
    )
    def test_server_without_an_answer_has_no_authority(
        self,
        network: FakeNetwork,
        authority: str
    ) -> None:
        """
        A server can set the AA bit and still say nothing about the name
        """
        network.servers[NS1] = replies(authority = authority)
        assert not trace_dns("www.shop.test").hops[2].is_authoritative

    def test_recursion_is_never_requested(self, network: FakeNetwork) -> None:
        """
        No query of a trace asks the server to recurse on its behalf
        """
        trace_dns("www.shop.test")
        assert len(network.queries) == 3
        assert not any(query.message.flags & dns.flags.RD for query in network.queries)

    def test_truncated_reply_is_fetched_over_tcp(self, network: FakeNetwork) -> None:
        """
        An answer too large for UDP is asked for once more over TCP
        """
        records = [f'shop.test. 300 IN TXT "key-{i}={"x" * 60}"' for i in range(12)]
        network.servers[NS1] = answers("\n".join(records), authoritative = True)
        result = trace_dns("shop.test", "TXT")
        assert result.final_answer == f'"key-0={"x" * 60}"'
        assert result.error is None
        assert [query.transport
                for query in network.queries] == ["udp",
                                                  "udp",
                                                  "udp",
                                                  "tcp"]

    def test_every_reply_has_a_time_limit(self, network: FakeNetwork) -> None:
        """
        A server that has gone silent cannot hold the trace, neither over UDP nor over TCP
        """
        network.servers[NS1] = replies(answer = LONG_ANSWER)
        trace_dns("www.shop.test")
        assert network.queries[-1].transport == "tcp"
        assert {query.timeout for query in network.queries} == {TRACE_TIMEOUT}

    def test_nameserver_without_glue_is_looked_up_when_reached(
        self,
        network: FakeNetwork
    ) -> None:
        """
        Names are resolved one at a time and only until a server answers
        """
        network.servers[REGISTRY] = delegates(
            {"shop.test.": {
                "ns1.example.com.": None,
                "ns2.example.com.": None
            }}
        )
        network.servers[SYSTEM_RESOLVER] = answers(f"ns1.example.com. 300 IN A {NS1}")
        result = trace_dns("www.shop.test")
        assert result.final_answer == "203.0.113.50"
        assert [query.server for query in network.queries].count(SYSTEM_RESOLVER) == 1

    def test_nameserver_with_glue_is_asked_first(self, network: FakeNetwork) -> None:
        """
        A server whose address is already known saves the extra lookup
        """
        network.servers[REGISTRY] = delegates(
            {"shop.test.": {
                "ns1.example.com.": None,
                "ns2.shop.test.": NS2
            }}
        )
        result = trace_dns("www.shop.test")
        assert result.hops[2].server == "ns2.shop.test"
        assert SYSTEM_RESOLVER not in [query.server for query in network.queries]

    def test_glue_of_another_class_is_not_an_address(
        self,
        network: FakeNetwork
    ) -> None:
        """
        An A record outside the internet class holds no IP address and is passed over
        """
        network.servers[REGISTRY] = replies(
            authority = SHOP_NS,
            additional = r"ns1.shop.test. 300 HS A \# 4 C0000201",
            authoritative = False,
        )
        network.servers[SYSTEM_RESOLVER] = answers(SHOP_GLUE)
        result = trace_dns("www.shop.test")
        assert result.hops[2].server_ip == NS1
        assert result.final_answer == "203.0.113.50"

    def test_nameserver_that_does_not_resolve_is_a_failed_hop(
        self,
        network: FakeNetwork
    ) -> None:
        """
        A nameserver name without an address is shown and the next one is tried
        """
        network.servers[REGISTRY] = delegates(
            {"shop.test.": {
                "ns1.expired.example.": None,
                "ns2.example.com.": None
            }}
        )
        network.servers[SYSTEM_RESOLVER] = answers(f"ns2.example.com. 300 IN A {NS2}")
        result = trace_dns("www.shop.test")
        assert result.hops[2].server == "ns1.expired.example"
        assert result.hops[2].server_ip is None
        assert "does not exist" in result.hops[2].response
        assert result.final_answer == "203.0.113.50"

    def test_missing_system_server_is_a_failed_hop(self, network: FakeNetwork) -> None:
        """
        A nameserver without glue cannot be looked up on a machine without a DNS server
        """
        network.resolv_conf = NO_NAMESERVER
        network.servers[REGISTRY] = delegates(
            {"shop.test.": {
                "ns1.example.com.": None
            }}
        )
        result = trace_dns("www.shop.test")
        assert result.hops[2].response == NO_SYSTEM_SERVER

    @pytest.mark.parametrize(("domain", "queried"), INTERNATIONAL_NAMES)
    def test_international_name_is_traced_as_a_browser_would(
        self,
        network: FakeNetwork,
        domain: str,
        queried: str
    ) -> None:
        """
        A trace asks for the same name that a lookup does
        """
        trace_dns(domain)
        assert network.queries[0].message.question[0].name.to_text() == queried

    def test_any_accepts_a_record_of_every_type(self, network: FakeNetwork) -> None:
        """
        An ANY trace ends with whatever record the server chose to return
        """
        network.servers[NS1] = replies(answer = 'shop.test. 300 IN HINFO "RFC8482" ""')
        result = trace_dns("shop.test", "ANY")
        assert result.final_answer == '"RFC8482" ""'
        assert result.error is None

    @pytest.mark.parametrize(
        ("domain",
         "record_type"),
        [
            ("bad..name",
             "A"),
            (f"{EMOJI}\N{TRADE MARK SIGN}.example",
             "A"),
            ("example.com",
             "NOPE"),
            ("example.com",
             "TYPE99999")
        ],
    )
    def test_invalid_question_is_an_error(
        self,
        network: FakeNetwork,
        domain: str,
        record_type: str
    ) -> None:
        """
        A name or type that cannot be put in a query is reported without sending one
        """
        result = trace_dns(domain, record_type)
        assert result.error
        assert network.queries == []


class TestBatchLookup:
    """
    Tests for batch DNS lookups
    """
    async def test_batch_lookup_multiple_domains(self, network: FakeNetwork) -> None:
        """
        Batch lookup returns the records of each domain in the same order as input
        """
        network.servers[SYSTEM_RESOLVER] = answers(
            """
            one.example. 300 IN A 203.0.113.1
            two.example. 300 IN A 203.0.113.2
            """
        )
        results = await batch_lookup(["two.example", "one.example"], [RecordType.A])
        assert [(result.domain,
                 result.records[0].value) for result in results] == [
                     ("two.example",
                      "203.0.113.2"),
                     ("one.example",
                      "203.0.113.1"),
                 ]

    async def test_batch_lookup_empty_list(self) -> None:
        """
        Batch lookup with an empty domain list returns an empty list
        """
        results = await batch_lookup([], [RecordType.A])
        assert results == []

    async def test_invalid_line_does_not_stop_the_others(
        self,
        network: FakeNetwork
    ) -> None:
        """
        A line that is no domain name fails alone and the rest of the list is answered
        """
        network.servers[SYSTEM_RESOLVER] = answers("one.example. 300 IN A 203.0.113.1")
        results = await batch_lookup([r"\999", "one.example"], [RecordType.A])
        assert len(results[0].errors) == 1
        assert [record.value for record in results[1].records] == ["203.0.113.1"]

    @pytest.mark.parametrize("record_types", [None, [RecordType.A]])
    async def test_batch_limits_the_queries_in_flight(
        self,
        network: FakeNetwork,
        record_types: list[RecordType] | None
    ) -> None:
        """
        A long list resolves in full without opening a socket per query at once
        """
        network.servers[SYSTEM_RESOLVER] = replies(
            answer = "example.com. 300 IN A 203.0.113.10"
        )
        results = await batch_lookup(["example.com"] * 250, record_types)
        assert all(result.records for result in results)
        assert MAX_CONCURRENT_QUERIES / 2 < network.busiest <= MAX_CONCURRENT_QUERIES
