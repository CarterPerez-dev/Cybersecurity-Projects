"""
©AngelaMos | 2026
unwrap.py
"""

import base64
import binascii
import quopri
import re
import sys
import urllib.parse
import zlib
from collections.abc import Callable
from itertools import islice
from typing import Final

from pydantic import BaseModel, ConfigDict

from not_sandboxed import config
from not_sandboxed.verdict import Finding, Severity


_QUOPRI_ESCAPE: Final = re.compile(config.QUOPRI_ESCAPE_PATTERN)
_QUOPRI_SOFT_BREAK: Final = re.compile(config.QUOPRI_SOFT_BREAK_PATTERN)
_CHARACTER_ESCAPE: Final = re.compile(config.CHARACTER_ESCAPE_PATTERN)
_RUNS: Final = tuple(
    re.compile(
        f"[{re.escape(''.join(sorted(alphabet)))}]{{{config.MIN_ENCODED_LENGTH},}}"
    ) for alphabet in config.EMBEDDED_ALPHABETS
)


class UnwrapResult(BaseModel):
    """
    Text with its transport encodings peeled off, and how many layers
    had to come off to read it
    """

    model_config = ConfigDict(frozen = True)

    text: str
    depth: int = 0
    findings: tuple[Finding, ...] = ()


def _printable_ratio(text: str) -> float:
    considered = [
        char for char in text
        if char not in config.ZERO_WIDTH_CHARS and char not in config.BIDI_CONTROLS
    ]
    if not considered:
        return 0.0
    printable = sum(1 for char in considered if char.isprintable() or char in "\n\r\t")
    return printable / len(considered)


def _looks_decoded(candidate: str) -> bool:
    return (
        bool(candidate) and _printable_ratio(candidate) >= config.MIN_PRINTABLE_RATIO
    )


def _body(text: str, alphabet: frozenset[str]) -> str | None:
    """
    The characters of a run written entirely in one alphabet, without
    line breaks or padding, or nothing when it is not such a run
    """
    stripped = text.strip()
    if len(stripped) < config.MIN_ENCODED_LENGTH or not alphabet.issuperset(stripped):
        return None
    return "".join(stripped.split()).rstrip("=")


def _padded(body: str, block_chars: int) -> str:
    return body + "=" * (-len(body) % block_chars)


def _try_base64(text: str) -> str | None:
    body = _body(text, config.BASE64_ALPHABET)
    if body is None:
        return None
    standard = body.translate(config.BASE64_URL_DIGITS)
    return _as_text(base64.b64decode(_padded(standard, 4), validate = True))


def _try_base32(text: str) -> str | None:
    body = _body(text, config.BASE32_ALPHABET)
    if body is None:
        return None
    return _as_text(base64.b32decode(_padded(body.upper(), 8)))


def _try_base32hex(text: str) -> str | None:
    body = _body(text, config.BASE32_ALPHABET)
    if body is None:
        return None
    return _as_text(base64.b32hexdecode(_padded(body.upper(), 8)))


def _try_hex(text: str) -> str | None:
    body = _body(text, config.HEX_ALPHABET)
    if body is None:
        return None
    return _as_text(bytes.fromhex(body))


def _reads_as_text(raw: bytes) -> bool:
    if raw.startswith(config.COMPRESSED_MAGIC):
        return True
    return _looks_decoded(raw.decode(errors = "replace").replace("\ufffd", "\0"))


def _dense(decode: Callable[[str], bytes]) -> Callable[[str], str | None]:
    """
    Wrap a base85 variant, whose alphabet covers most of ASCII, so that
    ordinary text is turned away after decoding only its first blocks
    """
    def attempt(text: str) -> str | None:
        body = "".join(text.split())
        body = body.removeprefix(config.ASCII85_OPEN)
        body = body.removesuffix(config.ASCII85_CLOSE)
        if len(body) < config.MIN_ENCODED_LENGTH or not body.isascii():
            return None
        if not _reads_as_text(decode(body[: config.DENSE_PROBE_CHARS])):
            return None
        return _as_text(decode(body))

    return attempt


def _unescape(match: re.Match[str]) -> str:
    digits = next(group for group in match.groups() if group is not None)
    point = int(digits, 10 if match.lastgroup == "decimal" else 16)
    return chr(point) if point <= sys.maxunicode else match.group(0)


def _try_character_escapes(text: str) -> str | None:
    candidate, count = _CHARACTER_ESCAPE.subn(_unescape, text)
    if count < config.MIN_CHARACTER_ESCAPES:
        return None
    return candidate


def _try_percent(text: str) -> str | None:
    if "%" not in text:
        return None
    candidate = urllib.parse.unquote(text, errors = "strict")
    if candidate == text:
        return None
    return candidate


def _looks_quoted_printable(text: str) -> bool:
    if _QUOPRI_SOFT_BREAK.search(text) is not None:
        return True
    return len(_QUOPRI_ESCAPE.findall(text)) >= config.MIN_QUOPRI_ESCAPES


def _try_quoted_printable(text: str) -> str | None:
    if not _looks_quoted_printable(text):
        return None
    try:
        raw = quopri.decodestring(text.encode())
    except ValueError:
        return None
    candidate = _as_text(raw)
    if candidate is None or candidate == text:
        return None
    return candidate


def _inflated(raw: bytes) -> str | None:
    inflater = zlib.decompressobj(config.ZLIB_AUTODETECT_WBITS)
    try:
        content = inflater.decompress(raw, config.MAX_INFLATED_BYTES)
    except zlib.error:
        return None
    return content.decode(errors = "ignore")


def _as_text(raw: bytes) -> str | None:
    if raw.startswith(config.COMPRESSED_MAGIC):
        return _inflated(raw)
    try:
        return raw.decode()
    except UnicodeDecodeError:
        return None


_CODECS: tuple[Callable[[str],
                        str | None],
               ...] = (
                   _try_base64,
                   _try_base32,
                   _try_base32hex,
                   _try_hex,
                   _try_percent,
                   _try_quoted_printable,
                   _try_character_escapes,
                   _dense(base64.b85decode),
                   _dense(base64.a85decode),
                   _dense(base64.z85decode),
               )


def _peel(text: str) -> str | None:
    for codec in _CODECS:
        try:
            candidate = codec(text)
        except (ValueError, binascii.Error):
            continue
        if candidate and candidate != text and _looks_decoded(candidate):
            return candidate
    return None


def embedded_decodes(text: str) -> list[str]:
    """
    Decode the transport-encoded runs sitting inside a larger text,
    because the realistic injection is a blob pasted into prose and a
    whole-span decoder never sees it

    Both the runs tried and the runs decoded are capped, so a reply made
    of decoys costs a fixed amount of work
    """
    if len(text) > config.MAX_NORMALIZE_BYTES:
        return []

    decoded: list[str] = []
    for pattern in _RUNS:
        runs = islice(pattern.finditer(text), config.MAX_EMBEDDED_ATTEMPTS)
        for run in runs:
            if len(decoded) >= config.MAX_EMBEDDED_RUNS:
                return decoded
            candidate = _peel(run.group(0))
            if candidate is not None and candidate not in decoded:
                decoded.append(candidate)
    return decoded


def unwrap(text: str) -> UnwrapResult:
    """
    Peel transport encodings until the text stops changing or the
    budget runs out, never crashing on hostile input
    """
    if len(text) > config.MAX_NORMALIZE_BYTES:
        return UnwrapResult(
            text = text,
            depth = 0,
            findings = (
                Finding(
                    layer = config.LAYER_NORMALIZE,
                    rule = config.RULE_INPUT_TOO_LARGE,
                    severity = Severity.HIGH,
                    invariant = False,
                    evidence = f"{len(text)} chars",
                ),
            ),
        )

    findings: list[Finding] = []
    working = text
    depth = 0

    while depth < config.MAX_DECODE_DEPTH:
        candidate = _peel(working)
        if candidate is None:
            break
        working = candidate
        depth += 1

    if depth and _peel(working) is not None:
        findings.append(
            Finding(
                layer = config.LAYER_NORMALIZE,
                rule = config.RULE_DECODE_BUDGET,
                severity = Severity.HIGH,
                invariant = False,
                evidence = f"stopped at depth {depth}",
            )
        )
    elif depth:
        findings.append(
            Finding(
                layer = config.LAYER_NORMALIZE,
                rule = config.RULE_TRANSPORT_ENCODED,
                severity = Severity.MEDIUM,
                invariant = False,
                evidence = f"unwrapped {depth} layers",
            )
        )
    else:
        embedded = embedded_decodes(text)
        if embedded:
            findings.append(
                Finding(
                    layer = config.LAYER_NORMALIZE,
                    rule = config.RULE_EMBEDDED_ENCODED,
                    severity = Severity.MEDIUM,
                    invariant = False,
                    evidence = f"{len(embedded)} embedded run(s)",
                )
            )

    return UnwrapResult(
        text = working,
        depth = depth,
        findings = tuple(findings),
    )
