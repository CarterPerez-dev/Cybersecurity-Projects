"""
ⒸAngelaMos | 2026
whois_lookup.py

WHOIS domain information lookup and display

Wraps the python-whois library to query domain registration data and
normalize results into the WhoisResult dataclass. Handles the inconsistent
responses that whois returns across registrars (single values vs lists,
missing fields, and a different field name for the same fact per registry).
Also provides Rich table rendering and JSON serialization for the whois CLI
command.

DNS Belgium does not publish the registrant of a .be domain, and python-whois
files the registrar and its technical contact under name and org, so no
registrant is read from those replies. In a .hk, .tw, or .uk reply its pattern
for the registrant's country can match another contact or the next heading, so
no country is read from those.

python-whois returns a failed connection as if it were the text of a reply. It
would raise the error with ignore_socket_errors turned off, but then a
registrar's server that is down would also discard what the registry has
answered before. So the text is recognized here and shown as the error.

python-whois encodes international names by IDNA 2003, which would look up
fass.de for faß.de. A label with a character that it would replace is encoded
here first. All other labels stay as they were typed, because python-whois
finds public suffixes such as 公司.cn only in Unicode.

Key exports:
  WhoisResult - Dataclass with registrar, dates, name servers, DNSSEC, and error fields
  lookup_whois() - Queries WHOIS and returns a normalized WhoisResult
  print_whois_result() - Renders WhoisResult as a two-column Rich table
  whois_to_json() - Serializes WhoisResult to a JSON string with ISO date formatting

Connects to:
  cli.py - lookup_whois(), print_whois_result(), whois_to_json() called in the whois command
  output.py - imports the shared console, fixed_label(), and print_header()
  resolver.py - imports parse_name(), name_text(), and IDNA_2003_REPLACED
"""

from __future__ import annotations

import json
import re
from dataclasses import (
    dataclass,
    field,
)
from datetime import datetime
from typing import Any

import whois
from rich import box
from rich.table import Table
from rich.text import Text

from dnslookup.output import console, fixed_label, print_header
from dnslookup.resolver import IDNA_2003_REPLACED, name_text, parse_name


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
CONNECTION_ERROR = "Socket not responding: "
STATUS_LINK = re.compile(r"[\s(-]*https?://\S+")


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


def unique_statuses(statuses: list[str]) -> list[str]:
    """
    Drop a status that only differs from an earlier one in the link that explains it
    """
    by_text: dict[str, str] = {}
    for status in statuses:
        by_text.setdefault(STATUS_LINK.sub("", status).lower(), status)

    return list(by_text.values())


def whois_name(domain: str) -> str:
    """
    Encode the labels that python-whois would turn into a different name
    """
    labels = domain.split(".")
    for i, label in enumerate(labels):
        if IDNA_2003_REPLACED.intersection(label):
            labels[i] = name_text(parse_name(label))

    return ".".join(labels)


def lookup_whois(domain: str) -> WhoisResult:
    """
    Perform WHOIS lookup for a domain
    """
    result = WhoisResult(domain = domain)

    try:
        w = whois.whois(whois_name(domain))

        if w.domain_name is None:
            result.error = "Domain not found or WHOIS data unavailable"
            if w.text.startswith(CONNECTION_ERROR):
                result.error = w.text
            return result

        result.registrar = w.registrar
        result.creation_date = w.creation_date
        result.expiration_date = w.expiration_date
        result.updated_date = w.updated_date

        status = w.status or []
        result.status = [status] if isinstance(status, str) else unique_statuses(status)

        name_servers = w.name_servers or []
        if isinstance(name_servers, str):
            name_servers = [name_servers]
        result.name_servers = [ns.lower() for ns in name_servers]

        if not w.domain.endswith(HIDDEN_REGISTRANT_TLD):
            result.registrant = first_value(w, *REGISTRANT_FIELDS)
        if not w.domain.endswith(MISREAD_COUNTRY_TLDS):
            result.registrant_country = first_value(w, *COUNTRY_FIELDS)
        result.dnssec = first_value(w, "dnssec")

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
