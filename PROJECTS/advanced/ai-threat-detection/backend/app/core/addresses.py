"""
©AngelaMos | 2026
addresses.py

Finds clients in the log by what somebody types of an address

An empty list of threats reads as an all-clear, so a search
must not come back empty because of the way an address was
typed. nginx writes the address of a client in one way: in
lower case, without leading zeros, and with :: in place of the
longest run of zeros. An IPv4 client is 203.0.113.7 in the log
of one server and ::ffff:203.0.113.7 in that of another one,
whose socket is open for IPv6 as well

What is typed is always the beginning of an address, also if
it is one already. 203.0.113.7 finds 203.0.113.77 too, and
2001:db8:: finds 2001:db8::1. beginnings_of returns patterns
for LIKE that find every address which begins like that in one
of its valid spellings, and nothing if no address does. It
tries the last question out: some ending has to make an address
of the text

:: can stand for any number of zeros, so _written_out has the
text once for each of them. If in doubt, the patterns find too
much and not too little. A last group that has only zeros so
far can go on as 0a00, and an IPv4 address that ends an IPv6
address is two groups in the log, so everything up to the
colon before them counts. Two beginnings are taken for what
they look like. Digits behind ::ffff: are decimal as long as
they can be, and digits behind any other colon are hexadecimal
until a dot follows them

spellings_of returns the ways to write the address itself, if
it is complete. A client on a unix socket has no address, and
nginx writes unix: for it

Connects to:
  schemas/threats         - refuses what no address begins with
  services/threat_service - looks for the beginnings, and lists
                             the address itself first
"""

import re
from collections.abc import Iterator
from ipaddress import ip_address


_UNIX_SOCKET = "unix:"
_MAPPED_IPV4 = "::ffff:"
_MAPPED_GROUPS = ["0", "0", "0", "0", "0", "ffff"]
_GROUPS = 8
_GROUP_DIGITS = 4
_ENDINGS = ("", "::", ":", "0", ".0", "0.0", ".0.0", "0.0.0", ".0.0.0")

_IPV4_NUMBER = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_IPV4_BEGINNING = re.compile(rf"(?:{_IPV4_NUMBER}\.){{0,3}}{_IPV4_NUMBER}?")
_ZERO_GROUPS = re.compile(r"(?:^|:)0(?::0)*(?::|$)")


def beginnings_of(text: str) -> list[str]:
    """
    Patterns for LIKE that find every address which can begin with this text
    """
    lower = text.lower()
    if _UNIX_SOCKET.startswith(lower):
        return [f"{lower}%"]
    if not any(_as_logged(lower + ending) for ending in _ENDINGS):
        return []

    patterns = [*spellings_of(text), f"{text}%"]
    if ":" not in lower:
        patterns.append(f"{_MAPPED_IPV4}{lower}%")
    if ":" in lower or "." not in lower:
        for groups in _written_out(lower):
            patterns += _logged_beginnings(groups)
    return [*dict.fromkeys(patterns)]


def spellings_of(text: str) -> list[str]:
    """
    How this address is written in the log, if it is complete
    """
    address = _as_logged(text.lower())
    if address is None:
        return []
    ipv4 = address.removeprefix(_MAPPED_IPV4)
    logged = [ipv4, _MAPPED_IPV4 + ipv4] if "." in ipv4 else [address]
    return [*dict.fromkeys([text, *logged])]


def _as_logged(text: str) -> str | None:
    """
    The address as nginx writes it, or None if nginx would not write this one
    """
    if "%" in text:
        return None
    try:
        return str(ip_address(text))
    except ValueError:
        return None


def _written_out(text: str) -> Iterator[list[str]]:
    """
    The groups of the text, once for every number of zeros that :: can be
    """
    before, gap, after = text.partition("::")
    if not gap:
        yield text.split(":")
        return

    first = before.split(":") if before else []
    last = after.split(":")
    room = _GROUPS - len([*first, *filter(None, last)]) - ("." in after)
    fewest = room if "." in after else 1
    most = room if after else 1
    for zeros in range(fewest, most + 1):
        yield [*first, *["0"] * zeros, *last]


def _logged_beginnings(groups: list[str]) -> list[str]:
    """
    Patterns for the addresses that begin with these groups, of which the last
    one can go on
    """
    *complete, last = groups
    if len(last) == _GROUP_DIGITS and "." not in last:
        complete, last = groups, ""
    known = [group.lstrip("0") or "0" for group in complete]

    if known[: 6] == _MAPPED_GROUPS:
        is_decimal = len(known) == 6 and _IPV4_BEGINNING.fullmatch(last)
        ipv4 = last if is_decimal else ""
        any_ipv4 = f"{ipv4}%" if "." in ipv4 else f"{ipv4}%.%"
        return [any_ipv4, f"{_MAPPED_IPV4}{ipv4}%"]
    if len(known) == _GROUPS:
        return []

    begun = "" if "." in last else last.lstrip("0")
    text = ":".join([*known, begun])
    return [f"{text}%"] + [
        f"{text[: zeros.start()]}::{text[zeros.end() :]}%"
        for zeros in _ZERO_GROUPS.finditer(text)
    ]
