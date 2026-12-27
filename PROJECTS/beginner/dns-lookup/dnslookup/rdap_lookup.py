"""
ⒸAngelaMos | 2026
rdap_lookup.py

Registration lookup over RDAP, with WHOIS as the second choice

RDAP (RFC 9082 and 9083) is the successor of WHOIS. A registry answers with
JSON over HTTPS, so nothing has to be guessed from free text, a refusal has a
status code that names its kind, and nobody on the way can read or change the
reply. That is why it is asked first. WHOIS follows for an ending without an
RDAP server, and if the server gives no usable answer. It does not follow for
a domain that the server has no record of, because that is an answer. It does
not mean that the domain is free. Another organization can run a part of an
ending, as for ac.uk, so the error names the server that has no record. If the
404 comes with a web page, there is no RDAP at this address, and WHOIS follows.

Every address has to start with https://, and so does the one that a redirect
leads to. It is not enough that the client has no part for plain HTTP, because
urllib would hand such an address to a proxy that is reached over HTTPS itself.
A redirect can lead to the server of another company, so an error always names
the server that was asked last.

IANA lists the server of each ending (RFC 9224) and asks clients not to load
the list for every lookup. A copy is used until the time in the Expires header,
and after that only if no new one can be loaded. The copy is all that this tool
keeps between two runs, and a cache folder that cannot be used costs a request
and nothing else.

A record is matched against the form that each part should have. A part with
another form counts as missing, because servers leave things out, rename them,
and make mistakes, and the rest of the record is still worth showing. A text
without a visible character counts as missing too, because some servers hide a
name by sending a space.

A link does not have to say what it leads to (RFC 9083, section 4.2), so the one
to the registrar can come without a type. A website can be linked in the same
way. So a link without a type is only followed if no other one names JSON.

A result reads like a WHOIS reply in the format of ICANN, which most registries
use. So statuses have their WHOIS names (RFC 8056), with a link to ICANN's page
for those that it explains, and times are in whole seconds.

Key exports:
  SERVER_LIST_URL - Address of IANA's list of RDAP servers
  TIMEOUT - Seconds to wait for each address of a server that is silent
  MAX_REPLY_SIZE - Bytes after which a reply is cut off
  RdapError - Raised if a server gave no usable answer
  load_record() - Loads the RDAP record at an address
  lookup_registration() - Looks up a domain and returns a WhoisResult

Connects to:
  cli.py - lookup_registration() called in the whois command
  whois_lookup.py - imports WhoisResult, in_time(), typed_host(), registered_name(),
    lookup_whois(), REGISTRANT_WARNING, and WHOIS_ONLY_SUFFIX
  resolver.py - imports name_text() and error_text()
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from contextlib import suppress
from datetime import UTC, datetime
from email.message import Message
from email.utils import parsedate_to_datetime
from http import HTTPStatus
from http.client import HTTPException, HTTPMessage
from pathlib import Path
from typing import IO, Any, NamedTuple
from urllib.parse import quote, urljoin

import dns.exception

from dnslookup.resolver import error_text, name_text
from dnslookup.whois_lookup import (
    REGISTRANT_WARNING,
    WHOIS_ONLY_SUFFIX,
    WhoisResult,
    in_time,
    lookup_whois,
    registered_name,
    typed_host,
)


SERVER_LIST_URL = "https://data.iana.org/rdap/dns.json"
SECURE_SCHEME = "https://"
JSON = "json"
RDAP_TYPE = "application/rdap+json"
REQUEST_HEADERS = {
    "Accept": f"{RDAP_TYPE}, application/json",
    "User-Agent": "rdap-client",
}
TIMEOUT = 10.0
MAX_REPLY_SIZE = 1024 * 1024

CACHE_FOLDERS = {"darwin": "Library/Caches", "win32": "AppData/Local"}
DEFAULT_CACHE_FOLDER = ".cache"
SERVER_LIST_COPY = "dnslookup/rdap-servers.json"

STATUS_PAGE = "https://icann.org/epp"
EXPLAINED_STATUS = re.compile(
    "(client|server)((Delete|Renew|Transfer|Update)Prohibited|Hold)"
    "|pending(Create|Delete|Renew|Restore|Transfer|Update)"
    "|(add|autoRenew|redemption|renew|transfer)Period"
    "|inactive|ok"
)
RENAMED_STATUSES = {"active": "ok"}
WHOIS_DNSSEC = {True: "signedDelegation", False: "unsigned"}


class Contact(NamedTuple):
    """
    What a record says about a person or a company
    """
    name: str | None = None
    country: str | None = None
    handle: str | None = None


class RdapError(Exception):
    """
    A server gave no usable answer
    """
    def __init__(self, url: str, reason: str) -> None:
        self.host = url.split("/")[2] or url
        super().__init__(f"{self.host} gave no usable answer: {reason}")


class NotFoundError(RdapError):
    """
    A server does not have what was asked for
    """


class RedirectHandler(urllib.request.HTTPRedirectHandler):
    """
    Follows a redirect to HTTPS, and leaves any other one as an error of the server that sent it
    """
    def __init__(self, url: str) -> None:
        self.url = url

    def https_request(self, req: urllib.request.Request) -> urllib.request.Request:
        """
        Note the address of each request, the first one and each that a redirect leads to
        """
        self.url = req.full_url
        return req

    def http_error_302(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: HTTPMessage,
    ) -> Any:
        """
        Close the reply first, because urllib would read all text that comes with it
        """
        fp.close()
        address = headers.get("Location")
        if address and urljoin(req.full_url, address).startswith(SECURE_SCHEME):
            return super().http_error_302(req, fp, code, msg, headers)

        return None

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


def https_opener(redirects: RedirectHandler) -> urllib.request.OpenerDirector:
    """
    Build an HTTP client out of nothing but what a request over HTTPS needs
    """
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.ProxyHandler())
    opener.add_handler(urllib.request.HTTPSHandler())
    opener.add_handler(urllib.request.UnknownHandler())
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    opener.add_handler(redirects)
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    return opener


def is_missing_record(error: urllib.error.HTTPError) -> bool:
    """
    Tell an RDAP server without the record from a web server without the page
    """
    media_type = error.headers.get("Content-Type", RDAP_TYPE)
    return error.code == HTTPStatus.NOT_FOUND and JSON in media_type.lower()


def http_error_text(error: urllib.error.HTTPError) -> str:
    """
    Describe the status code of a reply, and where or when to ask again if the server says so
    """
    text = f"{error.code} {error.reason}".strip()
    address = error.headers.get("Location")
    delay = error.headers.get("Retry-After")

    if address:
        return f"{text}, which leads to {address}"
    if not delay:
        return text
    if delay.isdigit():
        return f"{text}, try again in {delay} seconds"
    return f"{text}, try again after {delay}"


def fetch(url: str, redirects: RedirectHandler) -> tuple[bytes, Message]:
    """
    Load a document, cut off at the size limit, and the headers that came with it
    """
    request = urllib.request.Request(url, headers = REQUEST_HEADERS)
    with https_opener(redirects).open(request, timeout = TIMEOUT) as reply:
        return reply.read(MAX_REPLY_SIZE), reply.headers


def load_json(url: str) -> tuple[Any, Message, str]:
    """
    Load a JSON document, the headers that came with it, and the address that it came from
    """
    redirects = RedirectHandler(url)
    try:
        body, headers = in_time(fetch, url, redirects)
    except urllib.error.HTTPError as e:
        e.close()
        error_class = NotFoundError if is_missing_record(e) else RdapError
        raise error_class(redirects.url, http_error_text(e)) from e
    except (OSError, HTTPException, ValueError) as e:
        reason = e.reason if isinstance(e, urllib.error.URLError) else e
        raise RdapError(redirects.url, str(reason)) from e

    try:
        return json.loads(body), headers, redirects.url
    except (ValueError, RecursionError) as e:
        raise RdapError(redirects.url, "it sent no JSON") from e


def cache_path() -> Path:
    """
    Get the place for the copy of IANA's list in the cache folder of the system
    """
    variable = "LOCALAPPDATA" if sys.platform == "win32" else "XDG_CACHE_HOME"
    folder = Path(os.environ.get(variable, ""))
    if not folder.is_absolute():
        folder = Path.home() / CACHE_FOLDERS.get(sys.platform, DEFAULT_CACHE_FOLDER)

    return folder / SERVER_LIST_COPY


def read_copy() -> tuple[float, list[Any]]:
    """
    Get the time until which the copy of IANA's list is valid, and its services
    """
    with suppress(OSError, ValueError, RuntimeError):
        match json.loads(cache_path().read_bytes()):
            case {"expires": int(expires) | float(expires), "services": [*services]}:
                return expires, services

    return 0, []


def save_copy(services: list[Any], headers: Message) -> None:
    """
    Keep the services of IANA's list with the time at which they get too old
    """
    expires = 0.0
    with suppress(ValueError):
        expires = parsedate_to_datetime(headers["Expires"]).timestamp()

    with suppress(OSError, RuntimeError):
        path = cache_path()
        path.parent.mkdir(mode = 0o700, parents = True, exist_ok = True)
        path.write_text(json.dumps({"expires": expires, "services": services}))


def load_services() -> list[Any]:
    """
    Get the services of IANA's list, from the copy if that is valid or IANA is out of reach
    """
    expires, services = read_copy()
    if time.time() < expires:
        return services

    try:
        content, headers, url = load_json(SERVER_LIST_URL)
    except RdapError:
        if services:
            return services
        raise

    match content:
        case {"services": [*services]}:
            save_copy(services, headers)
            return services

    raise RdapError(url, "it sent no list of servers")


def find_server(name: str) -> str | None:
    """
    Find the server for the longest ending of a name that IANA lists
    """
    if name.endswith(f".{WHOIS_ONLY_SUFFIX}"):
        return None

    services = load_services()
    labels = name.split(".")

    for i in range(len(labels)):
        ending = ".".join(labels[i :])
        for service in services:
            match service:
                case [[*endings], [*urls]] if ending in endings:
                    secure = (url for url in urls if str(url).startswith(SECURE_SCHEME))
                    return next(secure, None)

    return None


def load_record(url: str) -> dict[str, Any]:
    """
    Load the record of a domain
    """
    record, _, url = load_json(url)
    if isinstance(record, dict) and record.get("objectClassName") == "domain":
        return record

    raise RdapError(url, "it sent no domain record")


def read_list(record: dict[str, Any], member: str) -> list[Any]:
    """
    Get a list out of a record, which is empty if the record has none
    """
    value = record.get(member)
    return value if isinstance(value, list) else []


def read_dates(record: dict[str, Any]) -> dict[str, datetime]:
    """
    Get the time of everything that happened to a domain
    """
    dates = {}
    for event in read_list(record, "events"):
        match event:
            case {"eventAction": str(action), "eventDate": str(date)}:
                with suppress(ValueError):
                    time_sent = datetime.fromisoformat(date)
                    offset = time_sent.tzinfo or UTC
                    dates[action] = time_sent.replace(microsecond = 0, tzinfo = offset)

    return dates


def whois_status(status: str) -> str:
    """
    Write a status as WHOIS does, with a link if ICANN has a page that explains it
    """
    first, *others = status.split()
    joined = first + "".join(word.capitalize() for word in others)
    name = RENAMED_STATUSES.get(joined, joined)

    return f"{name} {STATUS_PAGE}#{name}" if EXPLAINED_STATUS.fullmatch(name) else name


def read_statuses(record: dict[str, Any]) -> list[str]:
    """
    Get the statuses of a domain in the words of WHOIS
    """
    statuses = []
    for status in read_list(record, "status"):
        match status:
            case str() if status.strip():
                statuses.append(whois_status(status))

    return statuses


def read_name_servers(record: dict[str, Any]) -> list[str]:
    """
    Get the names of the servers that a domain is delegated to
    """
    hosts = []
    for server in read_list(record, "nameservers"):
        match server:
            case {"ldhName": str(host)}:
                hosts.append(host.strip().rstrip(".").lower())

    return [host for host in hosts if host]


def read_dnssec(record: dict[str, Any]) -> str | None:
    """
    Get the DNSSEC status in the words of WHOIS
    """
    match record:
        case {"secureDNS": {"delegationSigned": bool(is_signed)}}:
            return WHOIS_DNSSEC[is_signed]

    return None


def read_card(card: list[Any]) -> Contact:
    """
    Get the name and the country out of a contact card, the company before the person
    """
    facts: dict[str, str] = {}
    for field in card:
        match field:
            case ["org" | "fn" as kind, _, _, str(text) | [str(text), *_], *_]:
                if text.strip():
                    facts.setdefault(kind, text.strip())
            case ["adr", {"cc": str(text)}, *_] if text.strip():
                facts.setdefault("country", text.strip())
            case ["adr", _, _, [*_, str(text)], *_] if text.strip():
                facts.setdefault("country", text.strip())

    return Contact(facts.get("org", facts.get("fn")), facts.get("country"))


def read_contact(record: dict[str, Any], role: str) -> Contact:
    """
    Get the name and the country of a contact, or its handle if it has no card
    """
    for contact in read_list(record, "entities"):
        match contact:
            case {"roles": [*roles], "vcardArray": [_, [*card]]} if role in roles:
                return read_card(card)
            case {"roles": [*roles], "handle": str(handle)} if role in roles:
                return Contact(handle = handle.strip() or None)

    return Contact()


def registrar_url(record: dict[str, Any]) -> str | None:
    """
    Get the address of the record that the registrar has of the same domain
    """
    untyped = None
    for link in read_list(record, "links"):
        match link:
            case {"rel": "related", "href": str(url)} if url.startswith(SECURE_SCHEME):
                media_type = link.get("type")
                if JSON in str(media_type).lower():
                    return url
                if not media_type:
                    untyped = untyped or url

    return untyped


def find_registrant(record: dict[str, Any]) -> tuple[Contact, list[str]]:
    """
    Get the registrant, and a warning if the registrar cannot add what the registry leaves out
    """
    known = read_contact(record, "registrant")
    url = registrar_url(record)
    if not url or (known.name and known.country):
        return known, []

    try:
        other = read_contact(load_record(url), "registrant")
    except RdapError as e:
        return known, [f"{REGISTRANT_WARNING} {e}"]

    registrant = Contact(
        name = known.name or other.name,
        country = known.country or other.country,
        handle = known.handle or other.handle,
    )
    return registrant, []


def lookup_rdap(name: str) -> WhoisResult | None:
    """
    Look up a registered name over RDAP, unless no server is known for it
    """
    server = find_server(name)
    if server is None:
        return None

    try:
        record = load_record(f"{server}domain/{quote(name)}")
    except NotFoundError as e:
        return WhoisResult(domain = name, error = f"{e.host} has no record of {name}")

    dates = read_dates(record)
    registrar = read_contact(record, "registrar")
    registrant, warnings = find_registrant(record)

    return WhoisResult(
        domain = name,
        registrar = registrar.name or registrar.handle,
        creation_date = dates.get("registration"),
        expiration_date = dates.get("expiration"),
        updated_date = dates.get("last changed"),
        status = read_statuses(record),
        name_servers = read_name_servers(record),
        registrant = registrant.name or registrant.handle,
        registrant_country = registrant.country,
        dnssec = read_dnssec(record),
        warnings = warnings,
    )


def lookup_registration(domain: str) -> WhoisResult:
    """
    Look up who registered a domain, over RDAP or else over WHOIS
    """
    problem = None

    try:
        host, address = typed_host(domain)
        registered, customer = registered_name(host)
        name = name_text(registered)
        result = lookup_rdap(name)
    except dns.exception.DNSException as e:
        return WhoisResult(domain = domain, error = error_text(e))
    except RdapError as e:
        result, problem = None, str(e)

    if result is None:
        result = lookup_whois(name)
        if result is None:
            error = problem or f"No RDAP or WHOIS server is known for {name}"
            result = WhoisResult(domain = domain, error = error)
        elif result.error and problem:
            result.error = f"{problem}. WHOIS: {result.error}"

    notes = []
    if (address or customer) and not result.error:
        notes.append(f"This is the registration of {name}.")
    if address:
        notes.append(
            f"The host name of {address} is {name_text(host)}, "
            "and whoever runs the address chooses that name."
        )
    if customer and not result.error:
        notes.append(f"{name_text(customer)} can belong to somebody else.")
    if notes:
        result.warnings.append(" ".join(notes))

    result.domain = domain
    return result
