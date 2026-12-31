"""
ⒸAngelaMos | 2026
whois_lookup.py

WHOIS domain information lookup and display

Wraps the python-whois library to query domain registration data and
normalize results into the WhoisResult dataclass. Handles the inconsistent
responses that whois returns across registrars (single values vs lists,
missing fields, and a different field name for the same fact per registry).
Also provides Rich table rendering and JSON serialization for the whois CLI
command, whether the result comes from WHOIS or from RDAP.

The function whois() of python-whois can turn a name into that of somebody else,
so its client is called directly. The client asks a wrong registry about .bid,
.ruhr, and some other endings, so WhoisClient turns to IANA for those.

python-whois can take hours for a short text that was made up for that, so a
process that can be stopped reads each reply. ask_whois() refuses one that is far
too long, because an error can hold all of it, and 5 MB can take Rich a minute.

Key exports:
  WhoisResult - Dataclass with registrar, dates, name servers, DNSSEC, error, and warnings
  in_time() - Runs an exchange with a server and gives up on it after DEADLINE
  typed_host() - Reads the host out of a domain or a URL, or looks up that of an IP address
  registered_name() - Cuts a host down to the part that a registry knows
  lookup_whois() - Queries WHOIS and returns a normalized WhoisResult, or None without a server
  print_whois_result() - Renders WhoisResult as a two-column Rich table
  whois_to_json() - Serializes WhoisResult to a JSON string with ISO date formatting

Connects to:
  cli.py - print_whois_result(), whois_to_json() called in the whois command
  rdap_lookup.py - fills a WhoisResult too, and calls lookup_whois() where RDAP has no answer
  output.py - imports the shared console, fixed_label(), and print_header()
  resolver.py - imports parse_name()
  whois_reader.py - imports read_in_time()
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from concurrent.futures import Future
from dataclasses import (
    dataclass,
    field,
)
from datetime import datetime
from importlib.resources import files
from threading import Thread
from typing import Any

import dns.inet
import dns.name
import dns.resolver
import whois
from rich import box
from rich.table import Table
from rich.text import Text
from whois.exceptions import WhoisDomainNotFoundError

from dnslookup.output import console, fixed_label, print_header
from dnslookup.resolver import parse_name
from dnslookup.whois_reader import read_in_time


REGISTRANT_FIELDS = (
    "org",
    "organization",
    "registrant_organization",
    "registrant_org",
    "registrant_company_name",
    "name",
    "registrant_name",
)
COUNTRY_FIELDS = ("country", "registrant_country")
HIDDEN_REGISTRANT_TLD = ".be"
MISREAD_COUNTRY_TLDS = (".hk", ".tw", ".uk")
MISROUTED_ENDING = re.compile(r".+(?:id|hr)|bz|city|group|style|xn--p1acf")
IANA_SERVER = re.compile(r"^whois:[ \t]+(\S+)", re.MULTILINE)
REGISTRANT_WARNING = "The registrant may be missing or incomplete."
MAX_REPLY_LENGTH = 64 * 1024
BLANK_FIELD_TLDS = (".ai", ".jp")
BLANK_FIELD = re.compile(r"^(?:[\w ]+:|(?:\w\. )?\[[\w ]+\])[ \t]*\r?\n", re.MULTILINE)
DNSSEC_LINE = re.compile(
    r"^[ \t]*DNSSEC[ \t]*:[ \t]*(\S+)",
    re.IGNORECASE | re.MULTILINE
)
REGISTRAR_SERVER = re.compile(
    r"^[ \t]*(?:Registrar )?WHOIS Server:[ \t]*(?:\w+://)?([\w-]+(?:\.[\w-]+)+)",
    re.IGNORECASE | re.MULTILINE
)
URL_HOST = re.compile(r"(?:[^/?#]*://)?(?:[^/?#]*@)?(\[[^]]*]|[^/?#:]*)")
PUBLIC_SUFFIX_LIST = "data/public_suffix_list.dat"
END_OF_REGISTRY_SUFFIXES = "// ===END ICANN DOMAINS==="
ANY_LABEL = "*"
WHOIS_ONLY_SUFFIX = "pp.ua"
DEADLINE = 30.0


@dataclass
class WhoisResult:
    """
    WHOIS lookup result
    """
    domain: str
    registrar: str | None = None
    creation_date: datetime | None = None
    expiration_date: datetime | None = None
    updated_date: datetime | None = None
    status: list[str] = field(default_factory = list)
    name_servers: list[str] = field(default_factory = list)
    registrant: str | None = None
    registrant_country: str | None = None
    dnssec: str | None = None
    error: str | None = None
    warnings: list[str] = field(default_factory = list)


def in_time[T](action: Callable[..., T], *args: Any, **options: Any) -> T:
    """
    Run an exchange with a server, and give up on it when the deadline is over
    """
    outcome: Future[T] = Future()

    def run() -> None:
        """
        Keep the result or the error of the exchange for the thread that waits
        """
        try:
            outcome.set_result(action(*args, **options))
        except BaseException as e:
            outcome.set_exception(e)

    thread = Thread(target = run, daemon = True)
    thread.start()
    thread.join(DEADLINE)
    if thread.is_alive():
        raise TimeoutError(f"no complete reply within {DEADLINE:g} seconds")

    return outcome.result()


def format_date(dt: datetime | list | None) -> str | Text:
    """
    Format datetime for display
    """
    if isinstance(dt, list):
        dt = dt[0] if dt else None

    if dt is None:
        return Text("-", style = "dim")

    if isinstance(dt, datetime):
        return dt.strftime("%Y-%m-%d")

    return str(dt)


def first_value(entry: dict[str, Any], *names: str) -> str | None:
    """
    Get the first value stored under any of the field names
    """
    for name in names:
        value = entry.get(name)
        if isinstance(value, list):
            value = value[0]
        if value:
            return str(value)

    return None


def typed_host(domain: str) -> tuple[dns.name.Name, str | None]:
    """
    Get the host out of what was typed, and the IP address if one led to it
    """
    host = domain.lstrip(".").replace("\\", "/")
    if not dns.inet.is_address(host) and (match := URL_HOST.match(host)):
        host = match[1].strip("[]")

    if dns.inet.is_address(host):
        return dns.resolver.resolve_address(host)[0].target, host

    return parse_name(host), None


def unicode_label(label: bytes) -> str:
    """
    Decode a label, unless it only looks like an encoded one
    """
    try:
        return dns.name.IDNA_2008_Practical.decode(label)
    except dns.name.IDNAException:
        return label.decode("latin-1")


def public_suffixes() -> tuple[set[str], set[str]]:
    """
    Load the rules for the endings of registries, and for domains with customers below them
    """
    rules = files(whois).joinpath(PUBLIC_SUFFIX_LIST).read_text(encoding = "utf-8")
    registries, _, companies = rules.partition(END_OF_REGISTRY_SUFFIXES)
    endings = {ANY_LABEL, WHOIS_ONLY_SUFFIX, *registries.splitlines()}
    return endings, set(companies.splitlines())


def registered_name(host: dns.name.Name) -> tuple[dns.name.Name, dns.name.Name | None]:
    """
    Cut a host down to the name that was registered, and to that of a customer below it
    """
    name = host.canonicalize()
    labels = [unicode_label(label) for label in name.labels[:-1]]
    registries, companies = public_suffixes()
    has_customers = ".".join(labels) in companies
    customer = None

    for i in range(len(labels)):
        suffix = ".".join(labels[i :])
        if f"!{suffix}" in registries:
            return dns.name.Name(name.labels[i :]), customer

        rules = {suffix, ".".join([ANY_LABEL, *labels[i + 1 :]])}
        below_suffix = dns.name.Name(name.labels[max(i - 1, 0):])
        if rules & registries:
            return below_suffix, customer
        if rules & companies and customer is None and not has_customers:
            customer = below_suffix

    return name, None


class WhoisClient(whois.NICClient):
    """
    Client of python-whois that knows which endings it would send to a wrong server
    """
    def choose_server(self, domain: str) -> str | None:
        """
        Get the server for the ending of a name, from IANA if python-whois has none or a wrong one
        """
        ending = domain.rpartition(".")[2]
        server: str | None = None
        if MISROUTED_ENDING.fullmatch(ending):
            server = self.findwhois_iana(ending)
        elif ending[: 1].isalpha():
            server = super().choose_server(domain)

        return server

    def findwhois_iana(self, tld: str) -> str | None:
        """
        Ask IANA for the server of an ending, in the same way as any other server
        """
        line = IANA_SERVER.search(ask_whois(self, tld, self.IANAHOST))
        return line[1] if line else None


def ask_whois(client: WhoisClient, name: str, server: str) -> str:
    """
    Get the reply of a single WHOIS server, unless it is empty or far too long
    """
    reply: str = in_time(
        client.whois,
        name,
        server,
        flags = 0,
        quiet = True,
        ignore_socket_errors = False,
    )
    if not reply.strip():
        raise ConnectionError("it sent an empty reply")
    if len(reply) > MAX_REPLY_LENGTH:
        raise ConnectionError(f"it sent more than {MAX_REPLY_LENGTH} characters")

    return reply


def read_reply(name: str, text: str) -> dict[str, Any]:
    """
    Read a reply in the format of the ending, and refuse one that is about no domain
    """
    labels = [unicode_label(label) for label in name.encode().split(b".")]
    if name.endswith(BLANK_FIELD_TLDS):
        text = BLANK_FIELD.sub("", text)

    entry = read_in_time(".".join(labels), text)
    if entry.get("domain_name") is None:
        raise WhoisDomainNotFoundError("Domain not found or WHOIS data unavailable")

    return entry


def read_registrant(name: str, entry: dict[str, Any]) -> tuple[str | None, str | None]:
    """
    Get the registrant and the country, unless they would be those of another contact
    """
    registrant = country = None
    if not name.endswith(HIDDEN_REGISTRANT_TLD):
        registrant = first_value(entry, *REGISTRANT_FIELDS)
    if not name.endswith(MISREAD_COUNTRY_TLDS):
        country = first_value(entry, *COUNTRY_FIELDS)

    return registrant, country


def ask_registrar(client: WhoisClient, server: str, result: WhoisResult) -> None:
    """
    Fill in what the registry leaves out about the registrant, or warn that it may be missing
    """
    name = result.domain
    try:
        entry = read_reply(name, ask_whois(client, name, server))
        registrant, country = read_registrant(name, entry)
        result.registrant = result.registrant or registrant
        result.registrant_country = result.registrant_country or country
    except Exception as e:
        is_unknown = isinstance(e, WhoisDomainNotFoundError)
        reason = f"it sent no record of {name}" if is_unknown else e
        problem = f"{server} gave no usable answer: {reason}"
        result.warnings.append(f"{REGISTRANT_WARNING} {problem}")


def lookup_whois(name: str) -> WhoisResult | None:
    """
    Look up a registered name over WHOIS, unless no server is known for it
    """
    has_ending = "." in name.strip(".")
    if not has_ending:
        return None

    result = WhoisResult(domain = name)
    client = WhoisClient()
    server = client.IANAHOST

    try:
        server = client.choose_server(name)
        if server is None:
            return None

        text = ask_whois(client, name, server)
        entry = read_reply(name, text)

        result.registrar = entry.get("registrar")
        result.creation_date = entry.get("creation_date")
        result.expiration_date = entry.get("expiration_date")
        result.updated_date = entry.get("updated_date")

        status = entry.get("status") or []
        result.status = [status] if isinstance(status, str) else status

        name_servers = entry.get("name_servers") or []
        if isinstance(name_servers, str):
            name_servers = [name_servers]
        result.name_servers = [ns.lower() for ns in name_servers]

        result.dnssec = first_value(entry, "dnssec")
        if result.dnssec is None and (line := DNSSEC_LINE.search(text)):
            result.dnssec = line[1]

        result.registrant, result.registrant_country = read_registrant(name, entry)
        is_complete = result.registrant and result.registrant_country
        if not is_complete and (registrar := REGISTRAR_SERVER.search(text)):
            ask_registrar(client, registrar[1], result)

    except OSError as e:
        result.error = f"{server} gave no usable answer: {e}"
    except Exception as e:
        result.error = str(e)

    return result


def print_whois_result(result: WhoisResult) -> None:
    """
    Display WHOIS result in a nice table
    """
    print_header(result.domain, "WHOIS", ":clipboard:")

    if result.error:
        console.print(fixed_label("[red]:x:[/red]"), result.error)
        console.print()
        return

    table = Table(
        box = box.ROUNDED,
        border_style = "blue",
        show_header = False,
        padding = (0,
                   1),
    )

    table.add_column("Field", style = "cyan", width = 15)
    table.add_column("Value", style = "green", overflow = "fold")

    if result.registrar:
        table.add_row("Registrar", result.registrar)

    if result.registrant:
        table.add_row("Registrant", result.registrant)

    if result.registrant_country:
        table.add_row("Country", result.registrant_country)

    table.add_row("Created", format_date(result.creation_date))
    table.add_row("Expires", format_date(result.expiration_date))
    table.add_row("Updated", format_date(result.updated_date))

    if result.status:
        status_display = result.status[0] if len(
            result.status
        ) == 1 else f"{len(result.status)} statuses"
        table.add_row("Status", status_display)

    if result.name_servers:
        for i, ns in enumerate(result.name_servers[: 4]):
            label = "Name Servers" if i == 0 else ""
            table.add_row(label, ns)

        if len(result.name_servers) > 4:
            hidden_count = len(result.name_servers) - 4
            table.add_row("", Text(f"... and {hidden_count} more", style = "dim"))

    if result.dnssec:
        table.add_row("DNSSEC", result.dnssec)

    console.print(table)
    console.print()


def whois_to_json(result: WhoisResult) -> str:
    """
    Convert WHOIS result to JSON string
    """
    def serialize_date(dt: datetime | list | None) -> str | None:
        """
        Write a date in ISO format, the first one if there are several
        """
        if dt is None:
            return None
        if isinstance(dt, list):
            dt = dt[0] if dt else None
        if isinstance(dt, datetime):
            return dt.isoformat()
        return str(dt) if dt else None

    data: dict[str,
               Any] = {
                   "domain": result.domain,
                   "registrar": result.registrar,
                   "creation_date": serialize_date(result.creation_date),
                   "expiration_date": serialize_date(result.expiration_date),
                   "updated_date": serialize_date(result.updated_date),
                   "status": result.status,
                   "name_servers": result.name_servers,
                   "registrant": result.registrant,
                   "registrant_country": result.registrant_country,
                   "dnssec": result.dnssec,
                   "error": result.error,
               }

    return json.dumps(data, indent = 2)
