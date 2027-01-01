"""
ⒸAngelaMos | 2026
resolver.py

Async DNS resolution with record type support

Core DNS engine built on dnspython, with async lookups and a synchronous trace.
Forward lookups fire all record type queries concurrently via asyncio.gather.
The trace function walks the DNS hierarchy starting from root servers, following
NS referrals until it reaches an authoritative server with the final answer.

International names are encoded as browsers do it: UTS 46 brings each letter into
its usual small form, and IDNA 2008 encodes the result. The older IDNA 2003 turns
faß.de into fass.de, which can belong to someone else. IDNA 2008 rejects emoji
and other signs, but domains with them exist. So a label that it rejects is sent
if it goes out as it was typed, and refused if it would turn into another one.

Key exports:
  RecordType - StrEnum of supported record types (A, AAAA, MX, NS, TXT, CNAME, SOA, PTR)
  ALL_RECORD_TYPES - Default list used by forward lookups (excludes PTR)
  DNSRecord - Single record with type, value, TTL, and optional priority
  DNSResult - Full lookup result with records, errors, timing, and nameserver
  TraceHop - One server asked during a trace with zone, IP, and response summary
  TraceResult - Full trace path including all hops and the final resolved answer
  parse_name() - Turns a typed domain into the name that goes into a query
  is_record_type() - Tells whether a trace can ask for a record type
  lookup() - Async forward lookup for one domain across multiple record types
  reverse_lookup() - Async PTR record lookup for an IP address
  trace_dns() - Synchronous DNS trace from root servers to authoritative servers
  batch_lookup() - Async concurrent lookup for a list of domains

Connects to:
  cli.py - calls lookup(), reverse_lookup(), trace_dns(), batch_lookup(), is_record_type()
  output.py - DNSResult, TraceResult, RecordType imported for display formatting
  whois_lookup.py - parse_name() imported there
  rdap_lookup.py - name_text() and error_text() imported there
"""

from __future__ import annotations

import asyncio
import re
import time
import unicodedata
from contextlib import suppress
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

import dns.asyncresolver
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import dns.reversename
import dns.rrset
import idna


class RecordType(StrEnum):
    """
    Supported DNS record types
    """
    A = "A"
    AAAA = "AAAA"
    MX = "MX"
    NS = "NS"
    TXT = "TXT"
    CNAME = "CNAME"
    SOA = "SOA"
    PTR = "PTR"


ALL_RECORD_TYPES = [
    RecordType.A,
    RecordType.AAAA,
    RecordType.MX,
    RecordType.NS,
    RecordType.TXT,
    RecordType.CNAME,
    RecordType.SOA,
]

MAX_CONCURRENT_QUERIES = 100
MAX_TRACE_HOPS = 50
TRACE_TIMEOUT = 3.0

ZONE_SIGN = "@"
ESCAPE = re.compile(r"\\(?:([0-9]{3})|[^0-9])")
LAST_ASCII_CODE = 127
ENCODED_PREFIX = "xn--"
JOINERS = frozenset("\N{ZERO WIDTH NON-JOINER}\N{ZERO WIDTH JOINER}")
RIGHT_TO_LEFT = frozenset({"R", "AL", "AN"})

NameServer = tuple[str, str | None]

ROOT_SERVERS: list[NameServer] = [
    ("a.root-servers.net",
     "198.41.0.4"),
    ("b.root-servers.net",
     "170.247.170.2"),
    ("c.root-servers.net",
     "192.33.4.12"),
]


@dataclass
class DNSRecord:
    """
    Represents a single DNS record
    """
    record_type: RecordType
    value: str
    ttl: int
    priority: int | None = None


@dataclass
class DNSResult:
    """
    Result of a DNS lookup
    """
    domain: str
    records: list[DNSRecord] = field(default_factory = list)
    errors: list[str] = field(default_factory = list)
    query_time_ms: float = 0.0
    nameserver: str | None = None
    failed_types: list[RecordType] = field(default_factory = list)


@dataclass
class TraceHop:
    """
    Represents a single hop in DNS resolution trace, authoritative if its server has the answer
    """
    zone: str
    server: str
    server_ip: str | None
    response: str
    is_authoritative: bool = False


@dataclass
class TraceResult:
    """
    Result of a DNS trace
    """
    domain: str
    hops: list[TraceHop] = field(default_factory = list)
    final_answer: str | None = None
    error: str | None = None


def name_text(name: dns.name.Name) -> str:
    """
    Format a name without its final dot, except for the root
    """
    return name.to_text(omit_final_dot = True)


def is_kept(char: str) -> bool:
    """
    Check if a browser sends a character as it is, in small letters, or drops an invisible one
    """
    sent = idna.uts46_remap(char, std3_rules = False)
    return not sent or sent.lower() == char.lower()


def encode_as_typed(label: str) -> bytes:
    """
    Encode a label that IDNA 2008 rejects, if nothing in it would turn into something else
    """
    sent = idna.uts46_remap(label, std3_rules = False)
    if sent.isascii() or not all(map(is_kept, label)):
        raise idna.IDNAError(f"{label!r} would turn into {sent!r}")

    if sent.startswith(ENCODED_PREFIX):
        raise idna.IDNAError(
            f"{label!r} starts with {ENCODED_PREFIX} and is not encoded"
        )

    if not JOINERS.isdisjoint(sent):
        raise idna.IDNAError(f"{label!r} has an invisible character in it")

    idna.check_initial_combiner(sent)
    if any(unicodedata.bidirectional(char) in RIGHT_TO_LEFT for char in sent):
        idna.check_bidi(sent)

    return ENCODED_PREFIX.encode() + sent.encode("punycode")


class BrowserCodec(dns.name.IDNA2008Codec):
    """
    Encodes a name by IDNA 2008, and one with symbols such as emoji as browsers do
    """
    def __init__(self) -> None:
        super().__init__(uts_46 = True, allow_pure_ascii = True)

    def encode(self, label: str) -> bytes:
        """
        Encode one label of a name, or refuse it if it would turn into another one
        """
        with suppress(dns.name.IDNAException):
            return super().encode(label)

        try:
            return encode_as_typed(label)
        except idna.IDNAError as e:
            raise dns.name.IDNAException(idna_exception = e) from e


def has_escaped_byte(name: str) -> bool:
    """
    Check if a name has an escape code in it that stands for a byte outside ASCII
    """
    codes = filter(None, ESCAPE.findall(name))
    return any(int(code) > LAST_ASCII_CODE for code in codes)


def parse_name(domain: str) -> dns.name.Name:
    """
    Parse a typed domain, unless it would turn into another one on the way
    """
    if not domain.isascii() and has_escaped_byte(domain):
        raise dns.name.BadEscape

    text = rf"\{domain}" if domain == ZONE_SIGN else domain
    return dns.name.from_text(text, idna_codec = BrowserCodec())


def is_record_type(text: str) -> bool:
    """
    Check if DNS has a record type of this name, including those that RecordType leaves out
    """
    with suppress(dns.exception.DNSException, ValueError):
        dns.rdatatype.from_text(text)
        return True

    return False


def error_text(error: Exception) -> str:
    """
    Describe why a lookup failed
    """
    if isinstance(error, dns.resolver.NoResolverConfiguration):
        return f"No system DNS server is configured: {error}"

    if isinstance(error, dns.resolver.NXDOMAIN):
        target = error.canonical_name
        if target not in error.qnames():
            return f"The CNAME target does not exist: {target}"

    return str(error)


def create_resolver(
    nameserver: str | None = None,
    timeout: float = 5.0,
) -> dns.asyncresolver.Resolver:
    """
    Create an async DNS resolver that asks the given server or those of the system
    """
    resolver = dns.asyncresolver.Resolver(configure = not nameserver)
    resolver.timeout = timeout
    resolver.lifetime = timeout * 2

    if nameserver:
        resolver.nameservers = [nameserver]

    return resolver


def extract_record_value(rdata: Any, record_type: RecordType) -> tuple[str, int | None]:
    """
    Extract value and priority from rdata based on record type
    """
    priority = None

    if record_type == RecordType.A or record_type == RecordType.AAAA:
        value = rdata.address
    elif record_type == RecordType.MX:
        value = name_text(rdata.exchange)
        priority = rdata.preference
    elif record_type in (RecordType.NS, RecordType.CNAME, RecordType.PTR):
        value = name_text(rdata.target)
    elif record_type == RecordType.TXT:
        value = rdata.to_text()
    elif record_type == RecordType.SOA:
        value = f"NS: {name_text(rdata.mname)}, Serial: {rdata.serial}"
    else:
        value = rdata.to_text()

    return value, priority


def find_soa(response: dns.message.Message) -> dns.rrset.RRset | None:
    """
    Find the SOA record that names the zone in which something does not exist
    """
    for rrset in response.authority:
        if rrset.rdtype == dns.rdatatype.SOA:
            return rrset

    return None


def is_referral(response: dns.message.Message) -> bool:
    """
    Check if a reply without an answer only names servers that may have one
    """
    if response.flags & dns.flags.AA or find_soa(response) is not None:
        return False

    return any(rrset.rdtype == dns.rdatatype.NS for rrset in response.authority)


async def query_record_type(
    name: dns.name.Name,
    record_type: RecordType,
    resolver: dns.asyncresolver.Resolver,
) -> list[DNSRecord]:
    """
    Query a single record type for a name
    """
    records = []

    try:
        answers = await resolver.resolve(name, record_type.value)

        for rdata in answers:
            value, priority = extract_record_value(rdata, record_type)
            records.append(
                DNSRecord(
                    record_type = record_type,
                    value = value,
                    ttl = answers.rrset.ttl,
                    priority = priority,
                )
            )
    except dns.resolver.NoAnswer as e:
        if is_referral(e.response()):
            raise dns.exception.DNSException(
                "The server only refers to other servers"
            ) from None

    return records


async def lookup(
    domain: str,
    record_types: list[RecordType] | None = None,
    nameserver: str | None = None,
    timeout: float = 5.0,
) -> DNSResult:
    """
    Perform DNS lookup for specified record types
    """
    if record_types is None:
        record_types = ALL_RECORD_TYPES

    result = DNSResult(domain = domain, nameserver = nameserver)

    try:
        name = parse_name(domain)
        resolver = create_resolver(nameserver, timeout)
    except dns.exception.DNSException as e:
        result.errors.append(error_text(e))
        result.failed_types.extend(record_types)
        return result

    start_time = time.perf_counter()

    tasks = [query_record_type(name, rt, resolver) for rt in record_types]
    query_results = await asyncio.gather(*tasks, return_exceptions = True)

    for record_type, query_result in zip(record_types, query_results, strict = True):
        if isinstance(query_result, dns.resolver.NXDOMAIN):
            error = error_text(query_result)
            if error not in result.errors:
                result.errors.append(error)
        elif isinstance(query_result, BaseException):
            result.failed_types.append(record_type)
            result.errors.append(f"{record_type}: {query_result}")
        else:
            result.records.extend(query_result)

    result.query_time_ms = (time.perf_counter() - start_time) * 1000

    return result


async def reverse_lookup(
    ip_address: str,
    nameserver: str | None = None,
    timeout: float = 5.0,
) -> DNSResult:
    """
    Perform reverse DNS lookup for an IP address
    """
    result = DNSResult(domain = ip_address, nameserver = nameserver)

    start_time = time.perf_counter()

    try:
        name = dns.reversename.from_address(ip_address)
        resolver = create_resolver(nameserver, timeout)
        with suppress(dns.resolver.NXDOMAIN):
            result.records = await query_record_type(name, RecordType.PTR, resolver)
        if not result.records:
            result.errors.append("No PTR record found")
    except dns.exception.DNSException as e:
        result.errors.append(error_text(e))

    result.query_time_ms = (time.perf_counter() - start_time) * 1000

    return result


def query_server(
    name: dns.name.Name,
    rdtype: dns.rdatatype.RdataType,
    server_ip: str,
) -> dns.message.Message:
    """
    Ask one server without requesting recursion, over TCP if the reply is truncated
    """
    query = dns.message.make_query(name, rdtype, flags = 0)
    response, _ = dns.query.udp_with_fallback(query, server_ip, timeout = TRACE_TIMEOUT)
    return response


def find_alias(
    chain: dns.message.ChainingResult,
    zone: dns.name.Name,
) -> dns.name.Name | None:
    """
    Find the CNAME target that this zone cannot answer for, if the reply has one
    """
    for link in chain.cnames:
        target: dns.name.Name = link[0].target
        if not target.is_subdomain(zone):
            return target

    return chain.canonical_name if chain.cnames and chain.answer is None else None


def find_answer(
    response: dns.message.Message,
    name: dns.name.Name,
    rdtype: dns.rdatatype.RdataType,
) -> dns.rrset.RRset | None:
    """
    Find the records that answer the question, which can be of any type for ANY
    """
    for rrset in response.answer:
        if rrset.name == name and rdtype in (rrset.rdtype, dns.rdatatype.ANY):
            return rrset

    return None


def find_referral(
    response: dns.message.Message,
    name: dns.name.Name,
    zone: dns.name.Name,
) -> dns.rrset.RRset | None:
    """
    Find the delegation that leads from the current zone closer to the name
    """
    for rrset in response.authority:
        if (rrset.rdtype == dns.rdatatype.NS and rrset.name != zone
                and rrset.name.is_subdomain(zone) and name.is_subdomain(rrset.name)):
            return rrset

    return None


def referral_servers(
    response: dns.message.Message,
    referral: dns.rrset.RRset,
) -> list[NameServer]:
    """
    List the name and address of each delegated server, those without an address last
    """
    servers: list[NameServer] = []
    for rdata in referral:
        glue = response.get_rrset(
            response.additional,
            rdata.target,
            dns.rdataclass.IN,
            dns.rdatatype.A,
        )
        servers.append((name_text(rdata.target), glue[0].address if glue else None))

    return sorted(servers, key = lambda server: server[1] is None)


def trace_dns(domain: str, record_type: str = "A") -> TraceResult:
    """
    Trace DNS resolution path from root to authoritative servers
    """
    result = TraceResult(domain = domain)

    try:
        name = parse_name(domain)
        rdtype = dns.rdatatype.from_text(record_type)
    except (dns.exception.DNSException, ValueError) as e:
        result.error = str(e)
        return result

    traced_names = {name}
    zone = dns.name.root
    servers = list(ROOT_SERVERS)

    while servers:
        if len(result.hops) == MAX_TRACE_HOPS:
            result.error = f"Gave up after asking {MAX_TRACE_HOPS} servers"
            return result

        server, address = servers.pop(0)
        hop = TraceHop(
            zone = name_text(zone),
            server = server,
            server_ip = address,
            response = "",
        )
        result.hops.append(hop)

        try:
            hop.server_ip = address or dns.resolver.resolve(server, "A")[0].address
            response = query_server(name, rdtype, hop.server_ip)
            rcode = response.rcode()
            if rcode not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
                hop.response = dns.rcode.to_text(rcode)
                continue
            chain = response.resolve_chaining()
        except (dns.exception.DNSException, OSError, EOFError) as e:
            hop.response = error_text(e)
            continue

        hop.is_authoritative = bool(response.flags & dns.flags.AA)
        note = "" if hop.is_authoritative else " (not authoritative)"

        alias = find_alias(chain, zone)
        if alias is not None:
            hop.response = f"CNAME: {name_text(alias)}{note}"
            if alias in traced_names:
                result.error = f"CNAME loop: {name_text(alias)} leads back to itself"
                return result
            traced_names.add(alias)
            name, zone, servers = alias, dns.name.root, list(ROOT_SERVERS)
            continue

        answer = find_answer(response, chain.canonical_name, rdtype)
        if answer is not None:
            result.final_answer = str(answer[0])
            hop.response = f"{record_type}: {result.final_answer}{note}"
            return result

        soa = find_soa(response)
        if soa is not None and not (soa.name.is_subdomain(zone)
                                    and name.is_subdomain(soa.name)):
            hop.is_authoritative = False
            hop.response = f"Lame: answers for zone '{name_text(soa.name)}'"
            continue

        if rcode == dns.rcode.NXDOMAIN:
            hop.response = f"NXDOMAIN{note}"
            result.error = f"{name_text(name)} does not exist (NXDOMAIN)"
            return result

        if soa is not None or (hop.is_authoritative and not response.authority):
            hop.response = f"No {record_type} record{note}"
            result.error = f"{name_text(name)} exists but has no {record_type} record"
            return result

        hop.is_authoritative = False
        referral = find_referral(response, name, zone)
        if referral is None:
            hop.response = "Lame: no answer and no usable referral"
            continue

        hop.response = f"Referred to {name_text(referral.name)} servers"
        zone, servers = referral.name, referral_servers(response, referral)

    result.error = f"No usable reply from any nameserver of zone '{name_text(zone)}'"
    return result


async def batch_lookup(
    domains: list[str],
    record_types: list[RecordType] | None = None,
    nameserver: str | None = None,
    timeout: float = 5.0,
) -> list[DNSResult]:
    """
    Perform DNS lookups for multiple domains concurrently
    """
    if record_types is None:
        record_types = ALL_RECORD_TYPES

    queries_per_domain = max(1, len(record_types))
    slots = asyncio.Semaphore(max(1, MAX_CONCURRENT_QUERIES // queries_per_domain))

    async def lookup_in_turn(domain: str) -> DNSResult:
        """
        Look up one domain as soon as a slot is free
        """
        async with slots:
            return await lookup(domain, record_types, nameserver, timeout)

    tasks = [lookup_in_turn(domain) for domain in domains]
    return await asyncio.gather(*tasks)
