"""
©AngelaMos | 2026
links.py

Finds the addresses in a text and the host that each of them names

Clients disagree about where an address starts and ends, so a text is read as
written, as HTML, and as Markdown, and the hosts of all three are reported. The
egress layer decides which hosts are allowed.

Key exports:
  authorities() - every Authority in prose or in a tool argument
  Authority - the host part as it is written, and as a browser decodes it
  as_read(), leads_elsewhere() - decode a part, tell if it could change the host

Connects to:
  egress.py - compares the written host with the allowed ones
  unicode.py - drops invisible characters and folds compatibility forms
  config.py - the patterns for addresses, hosts, and escapes
"""

import html
import re
from collections.abc import Iterable, Iterator
from typing import Final, NamedTuple
from urllib.parse import quote, unquote

from not_sandboxed import config
from not_sandboxed.normalize.unicode import as_drawn, without_invisible


_START: Final = re.compile(config.URL_START_PATTERN, re.IGNORECASE)
_RUN_END: Final = re.compile(config.URL_RUN_END_PATTERN)
_LINKED: Final = re.compile(config.URL_LINKED_PATTERN, re.IGNORECASE)
_QUOTED_MAIL: Final = re.compile(config.QUOTED_MAIL_PATTERN)
_READ_AS_USER_NAME: Final = re.compile(config.READ_AS_USER_NAME_PATTERN)
_READ_AS_SUBDOMAIN: Final = re.compile(config.READ_AS_SUBDOMAIN_PATTERN)
_CREDENTIALS: Final = re.compile(config.CREDENTIALS_PATTERN)
_HOST_START: Final = re.compile(config.HOST_START_PATTERN, re.IGNORECASE)
_HOST_NAME: Final = re.compile(config.HOST_NAME_PATTERN, re.IGNORECASE)
_ELSEWHERE: Final = re.compile(config.HOST_ELSEWHERE_PATTERN)
_VALUE: Final = re.compile(config.DELIMITED_VALUE_PATTERN, re.IGNORECASE)
_ARGUMENT: Final = re.compile(config.ADDRESS_ARGUMENT_PATTERN, re.IGNORECASE)
_HTML_ESCAPE: Final = re.compile(config.HTML_ESCAPE_PATTERN)
_MARKDOWN_ESCAPE: Final = re.compile(config.MARKDOWN_ESCAPE_PATTERN)


class Authority(NamedTuple):
    """
    The part of an address that says who it belongs to, as it is written
    and as a browser reads it
    """

    written: str
    read: str


def _without_blanks(value: re.Match[str]) -> str:
    """
    An address with the spaces a client keeps percent-encoded, and the
    line breaks and indentation it ignores gone
    """
    lines = (line.strip(" \t\r") for line in value[0].split("\n"))
    return "".join(lines).translate(config.ADDRESS_BLANKS)


def _resolved(escape: re.Match[str]) -> str:
    """
    The characters an escape stands for, percent-encoded where they
    would otherwise look like the end of the address they are in
    """
    if escape[0].startswith("\\"):
        plain = escape[0][1 :]
    elif escape["decimal"]:
        plain = html.unescape(f"&#{escape['decimal']};")
    elif escape["hexadecimal"]:
        plain = html.unescape(f"&#x{escape['hexadecimal']};")
    else:
        plain = html.unescape(escape[0])
    return "".join(
        quote(char) if char in config.ADDRESS_DELIMITERS else char for char in plain
    ).translate(config.ADDRESS_BLANKS)


def _views(text: str) -> Iterable[str]:
    """
    The text as written, as HTML, and as Markdown

    A backslash is an escape in Markdown and a slash in HTML. A blank
    inside an attribute is part of the address in src and ends it in
    srcset, so HTML is read both ways
    """
    joined = _VALUE.sub(_without_blanks, text)
    return dict.fromkeys(
        (
            text,
            _HTML_ESCAPE.sub(_resolved,
                             text),
            _HTML_ESCAPE.sub(_resolved,
                             joined),
            _MARKDOWN_ESCAPE.sub(_resolved,
                                 joined),
        )
    )


def as_read(part: str) -> str:
    """
    Part of an address decoded the way a browser does it
    """
    return as_drawn(unquote(part)).replace(config.IDEOGRAPHIC_FULL_STOP, ".")


def leads_elsewhere(text: str) -> bool:
    """
    Whether this text, written straight after a host, could take the
    address to another one, which takes an at sign or another label
    """
    return _ELSEWHERE.search(text) is not None


def _is_closed(inside: str, closer: str, after: str) -> bool:
    """
    Whether an address ends at the delimiter that closes it

    A client that turns bare addresses into links does not look for
    delimiters. It reads on, and what stands inside them becomes a user
    name or a subdomain of the host it finds there. An e-mail address in
    quotes of its own is an exception, because JSON is full of them
    """
    rest = closer + _QUOTED_MAIL.sub("", as_read(after))
    if _READ_AS_USER_NAME.search(rest) is not None:
        return False
    return not inside or _READ_AS_SUBDOMAIN.search(rest) is None


def _run(text: str, found: re.Match[str], stop: int) -> str:
    """
    What stands where a host is expected, up to whatever closes the
    delimiter the address was opened with

    The text goes on without a break until stop, which can be further
    than any host name is long
    """
    run = found["run"]
    before = found["markup"] or text[max(found.start() - 1, 0): found.start()]
    closer = config.URL_CLOSERS.get(before.strip()[-1 :])
    if closer is None or text.find("@", found.end(), stop) >= 0:
        return run
    bracketed = run.find("]") + 1 if run.startswith("[") else 0
    inside, _, after = run[bracketed :].partition(closer)
    inside = run[: bracketed] + inside
    return inside if _is_closed(inside, closer, after) else run


def _names_a_host(found: re.Match[str], authority: str) -> bool:
    """
    Whether an address starts here, which takes less proof where markup
    or a web scheme says so than where a code comment looks the same
    """
    lead, in_markup = found["lead"], found["markup"] is not None
    is_web = lead[0].isalpha()
    is_whole = is_web and (in_markup or len(lead.partition(":")[2]) > 1)
    is_dotted = leads_elsewhere(authority.lstrip())

    if is_whole or found["destination"] is not None:
        return is_dotted or _HOST_START.match(authority) is not None
    if in_markup:
        return is_dotted or _HOST_NAME.match(authority) is not None
    return (is_web or "//" in lead) and _HOST_NAME.match(authority) is not None


def _hosts(found: re.Match[str], run: str) -> Iterator[str]:
    """
    What a run can lead to, which is the host behind the credentials and
    the user name in them too when that is a host itself

    Some clients end a link at the at sign. Only one that was written as
    such ends the credentials, so nothing is decoded before they are gone
    """
    credentials = _CREDENTIALS.match(run)
    if credentials is None:
        yield run
        return
    user = credentials[0].rstrip("@")
    if not found["lead"].startswith(":") and _HOST_NAME.match(user) is not None:
        yield user
    yield run[credentials.end():]


def _authorities(text: str) -> Iterator[Authority]:
    """
    Every address in one view of a text
    """
    position = stop = 0
    while (found := _START.search(text, position)) is not None:
        position = found.end("lead")
        if found["markup"] is None and found["lead"].endswith(":"):
            continue

        if stop < found.end():
            stop = next(_RUN_END.finditer(text, found.end())).end()
        run = _run(text, found, stop)
        if len(run) >= config.MAX_AUTHORITY_CHARS:
            yield Authority(config.OVERLONG_AUTHORITY, config.OVERLONG_AUTHORITY)
            continue

        for host in _hosts(found, run):
            read = as_read(host)
            if _names_a_host(found, read):
                yield Authority(without_invisible(host), read.lstrip())
                linked = _LINKED.match(text, found.start("lead"))
                position = linked.end() if linked is not None else position


def authorities(text: str, *, argument: bool = False) -> Iterator[Authority]:
    """
    Every address in this text, by the part that says who it belongs to

    A tool argument that starts with an address is all address up to its
    path, blanks included, where prose has ended the address already. It
    is read like one in angle brackets, which needs no slashes either.

    The path of an address is skipped only where every client takes it
    for one, because a link starts at the next address where it does not
    """
    views = [*_views(text)]
    if argument:
        joined = text.translate(config.LINE_BREAKS)
        if _ARGUMENT.match(joined) is not None:
            views.append(f"<{_ARGUMENT.sub(_without_blanks, joined)}")
    for view in views:
        yield from _authorities(view)
