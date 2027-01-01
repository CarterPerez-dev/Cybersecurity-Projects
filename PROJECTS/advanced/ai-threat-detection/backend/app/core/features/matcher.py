"""
©AngelaMos | 2026
matcher.py

Runs the attack pattern rules over every form of a request
that nginx logs

nginx writes the request line still percent-encoded, and
escapes quotes, backslashes, and non-printable bytes as \\xHH.
request_uri undoes the escaping, which gives the URI as the
client sent it. matching_rules matches each rule against that
text, and those flagged as decoded also against up to
MAX_DECODE_ROUNDS URL-decoded versions, so encoding a payload
once or twice does not hide it. Decoding as Latin-1 keeps
every byte, including the 0xA0 that MySQL accepts as a space.
Rules flagged for headers also see the User-Agent and Referer.
MAX_INSPECTED_CHARS is the longest request line nginx accepts
by default, 8 KB, with every byte logged as an escape of four
characters

Every run of whitespace is reduced to one character before
matching, a newline if the run holds a line break and a space
otherwise. The patterns rely on this: they never repeat \\s,
so a request padded with spaces cannot make them backtrack

The rule engine and the has_attack_pattern feature both call
matching_rules, so the models are trained on the same
definition of an attack that the rules score

Connects to:
  core/features/
    patterns     - PATTERN_RULES
  core/features/
    extractor    - request_uri, has_attack_pattern feature
  core/detection/
    rules        - pattern rule scores
"""

import re
from urllib.parse import unquote_plus

from app.core.features.patterns import PATTERN_RULES, PatternRule
from app.core.ingestion.parsers import ParsedLogEntry


MAX_DECODE_ROUNDS = 2
MAX_INSPECTED_CHARS = 32_768

_NGINX_ESCAPE = re.compile(r"\\x([0-9A-Fa-f]{2})")
_WHITESPACE = re.compile(r"\s+")


def request_uri(entry: ParsedLogEntry) -> str:
    """
    Request URI as the client sent it, before any URL decoding
    """
    uri = entry.path
    if entry.query_string:
        uri = f"{entry.path}?{entry.query_string}"
    return _unescape(uri)


def matching_rules(entry: ParsedLogEntry) -> list[PatternRule]:
    """
    Pattern rules that match the request in any of its decoded forms
    """
    uri_forms = _decoded_forms(request_uri(entry))
    header_forms = [
        *_decoded_forms(_unescape(entry.user_agent)),
        *_decoded_forms(_unescape(entry.referer)),
    ]

    matched: list[PatternRule] = []
    for rule in PATTERN_RULES:
        texts = uri_forms if rule.decoded else uri_forms[: 1]
        if rule.headers:
            texts = texts + header_forms
        if any(rule.pattern.search(text) for text in texts):
            matched.append(rule)
    return matched


def _unescape(text: str) -> str:
    """
    Undo nginx's log escaping, up to the number of characters inspected
    """
    return _NGINX_ESCAPE.sub(
        lambda match: chr(int(match[1], 16)),
        text[: MAX_INSPECTED_CHARS]
    )


def _decoded_forms(text: str) -> list[str]:
    """
    The text itself, then the result of each URL-decoding round
    """
    forms = [text]
    for _ in range(MAX_DECODE_ROUNDS):
        decoded = unquote_plus(forms[-1], encoding = "latin-1")
        if decoded == forms[-1]:
            break
        forms.append(decoded)
    return [_WHITESPACE.sub(_single_whitespace, form) for form in forms]


def _single_whitespace(run: re.Match[str]) -> str:
    """
    One character standing in for a run of whitespace
    """
    return "\n" if "\n" in run[0] or "\r" in run[0] else " "
