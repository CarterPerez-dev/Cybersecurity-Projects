"""
©AngelaMos | 2026
test_addresses.py

Tests that a client is found by the beginning of its address,
however that is written

One address has many valid spellings. Groups can have leading
zeros or not, :: can stand for any run of zeros and not only
for the longest one, and the last two groups can be an IPv4
address with dots. _spellings writes an address in all of
these ways, and does not know how the search works. Every
spelling is cut after each character, and what is left has to
find the address the way nginx writes it. For an IPv4 client,
that is one of two ways

A search may find too much, but not so much that it is of no
use. What an ordinary beginning must not find is listed here
as well. test_api asks the same questions through the API

Connects to:
  core/addresses - beginnings_of, spellings_of
"""

import re
from collections.abc import Iterator
from ipaddress import IPv4Address, IPv6Address, ip_address

import pytest

from app.core.addresses import beginnings_of, spellings_of


CLIENTS = [
    "2001:db8::1",
    "2001:db8:a00::1",
    "2001:db8:a00:10::1",
    "2001:db8:0:1::7",
    "2001:db8::1:0:0:1",
    "2001:db8:0:0:1::",
    "2001:db8:0:1:1:1:1:1",
    "2001:db8:1:0:1:0:1:0",
    "2001:db8:1234:5678:9abc:def0:1234:5678",
    "64:ff9b::cb00:7107",
    "fe80::1",
    "::1",
]


def _spellings(address: str) -> Iterator[str]:
    """
    The valid ways to write an address, with all of its groups padded or none
    """
    number = int(IPv6Address(address))
    groups = [number >> shift & 0xffff for shift in range(112, -1, -16)]
    dotted = str(IPv4Address(number & 0xffffffff))
    for digits in ("x", "04x"):
        written = [f"{group:{digits}}" for group in groups]
        for tail in (written[6 :], [dotted]):
            texts = [*written[: 6], *tail]
            zeros = [group == 0 for group in groups[: 8 - 2 * (len(tail) == 1)]]
            yield ":".join(texts)
            for start in range(len(zeros)):
                for end in range(start + 1, len(zeros) + 1):
                    if all(zeros[start : end]):
                        before, after = texts[: start], texts[end :]
                        yield f"{':'.join(before)}::{':'.join(after)}"


def _finds(text: str, logged: str) -> bool:
    """
    Whether a search for the text finds an address in the log, like the LIKE
    of PostgreSQL would
    """
    return any(
        re.fullmatch(re.escape(pattern).replace("%",
                                                ".*"),
                     logged) for pattern in beginnings_of(text)
    )


def _is_in_the_first_number_of_dots(text: str, spelling: str) -> bool:
    """
    Whether the text ends in digits that only the dots behind them would show
    to be decimal
    """
    is_behind_the_last_colon = text.count(":") == spelling.count(":")
    return is_behind_the_last_colon and "." in spelling and "." not in text


@pytest.mark.parametrize("client", CLIENTS)
def test_every_beginning_of_every_spelling_finds_the_client(client: str) -> None:
    """
    Nobody reads that there was no attack because of a zero too many
    """
    missed = [
        spelling[: length]
        for spelling in _spellings(client)
        for length in range(1, len(spelling) + 1)
        if not _finds(spelling[: length], client)
        and not _is_in_the_first_number_of_dots(spelling[: length], spelling)
    ]

    assert str(ip_address(client)) == client
    assert missed == []


@pytest.mark.parametrize("client", CLIENTS)
def test_every_spelling_is_known_to_be_the_address_itself(client: str) -> None:
    """
    Its threats come before those of addresses that only begin with it
    """
    assert all(client in spellings_of(spelling) for spelling in _spellings(client))


@pytest.mark.parametrize("logged", ["203.0.113.7", "::ffff:203.0.113.7"])
@pytest.mark.parametrize(
    "spelling",
    [
        "203.0.113.7",
        "::ffff:203.0.113.7",
        "::FFFF:203.0.113.7",
        "0:0:0:0:0:ffff:203.0.113.7",
        "0000:0000:0000:0000:0000:ffff:203.0.113.7",
    ],
)
def test_ipv4_client_is_found_on_either_socket(spelling: str, logged: str) -> None:
    """
    The log does not show which of its two spellings somebody knows
    """
    shortest = max(1, len(spelling) - len("203.0.113.7"))
    beginnings = [spelling[: end] for end in range(shortest, len(spelling) + 1)]

    assert [text for text in beginnings if not _finds(text, logged)] == []
    assert logged in spellings_of(spelling)


@pytest.mark.parametrize("logged", ["203.0.113.7", "::ffff:203.0.113.7"])
@pytest.mark.parametrize("text", ["::ffff:cb", "::ffff:cb00", "::ffff:cb00:71"])
def test_ipv4_client_is_found_by_hexadecimal_digits(text: str, logged: str) -> None:
    """
    nginx never writes them, but other programs do
    """
    assert _finds(text, logged)
    assert logged in spellings_of("::ffff:cb00:7107")


@pytest.mark.parametrize(
    ("text",
     "others"),
    [
        ("203.0.113.7",
         ["203.0.113.8",
          "20.3.0.1",
          "::ffff:20.3.0.1"]),
        ("::ffff:20",
         ["2001:db8::1",
          "198.51.100.2"]),
        ("2001:0db8",
         ["2001:db80::1",
          "2001:db::8"]),
        ("2001:db8::1",
         ["2001:db8::2",
          "2001:db8:1::1"]),
        ("2001:db8:0:0:1",
         ["2001:db8::2:0:0:1",
          "2001:db8:1::"]),
        ("2001:0db8:0000:0000:0000:0000:0000:0001",
         ["2001:db8::1f",
          "2001:db8::1:5"]),
    ],
)
def test_ordinary_beginning_finds_nobody_else(text: str, others: list[str]) -> None:
    """
    A search that finds everybody would be of as little use as an empty one
    """
    assert [other for other in others if _finds(text, other)] == []
