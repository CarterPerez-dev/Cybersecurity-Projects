"""
©AngelaMos | 2026
unwrap.py

Takes transport encodings off a text, and decodes the blobs inside one

Percent, quoted-printable, hex, base32, base64, and base85 are read with gzip or
zlib inside as well, character escapes without. For a text that is too large or
unpacks to too much, unwrap() gives a finding and embedded_decodes() raises. The
limit on cuts is silent, though: a blob with a slash or dash in it is only cut
free of what it is glued to at MAX_EMBEDDED_CUTS places from each end.

Key exports:
  unwrap() - a whole text decoded, while blobs inside prose are only reported
  embedded_decodes() - what the blobs inside a text say
  peel() - the layers around a whole text taken off, and their number

Connects to:
  normalize.py - reports what unwrap() found
  views.py - searches what peel() and embedded_decodes() return
"""

import base64
import quopri
import re
import sys
import urllib.parse
import zlib
from collections.abc import Callable, Iterable, Iterator
from contextlib import suppress
from itertools import chain, count, islice
from typing import Final

from pydantic import BaseModel, ConfigDict

from not_sandboxed import config
from not_sandboxed.verdict import Finding, Severity


type _Codec = Callable[[str], bytes | None]

_QUOPRI_ESCAPE: Final = re.compile(config.QUOPRI_ESCAPE_PATTERN)
_QUOPRI_SOFT_BREAK: Final = re.compile(config.QUOPRI_SOFT_BREAK_PATTERN)
_QUOPRI_LITERAL: Final = re.compile(config.QUOPRI_LITERAL_PATTERN)
_CHARACTER_ESCAPE: Final = re.compile(config.CHARACTER_ESCAPE_PATTERN)
_DELIMITER: Final = re.compile(config.EMBEDDED_DELIMITER_PATTERN)
_LINE_MARGIN: Final = re.compile(config.LINE_MARGIN_PATTERN)
_NOT_COUNTED: Final = dict.fromkeys(
    map(ord,
        config.ZERO_WIDTH_CHARS | config.BIDI_CONTROLS | set("\n\r\t"))
)


class DecodeBudgetError(Exception):
    """
    Raised when decoding has to stop with part of the text still unread
    """


class UnwrapResult(BaseModel):
    """
    Text with its transport encodings peeled off, and how many layers
    had to come off to read it
    """

    model_config = ConfigDict(frozen = True)

    text: str
    depth: int = 0
    findings: tuple[Finding, ...] = ()


def _looks_decoded(candidate: str) -> bool:
    """
    Whether enough of a text can be printed for it to be more than random bytes
    """
    counted = candidate.translate(_NOT_COUNTED)
    if counted.isprintable():
        return bool(counted)
    printable = sum(map(str.isprintable, counted))
    return printable / len(counted) >= config.MIN_PRINTABLE_RATIO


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
    """
    A body filled up with equals signs to whole blocks
    """
    return body + "=" * (-len(body) % block_chars)


def _try_base64(text: str) -> bytes | None:
    """
    Decode base64 or base64url, with or without its padding
    """
    body = _body(text, config.BASE64_ALPHABET)
    if body is None:
        return None
    standard = body.translate(config.BASE64_URL_DIGITS)
    return base64.b64decode(_padded(standard, 4), validate = True)


def _try_base32(text: str) -> bytes | None:
    """
    Decode base32 in upper or lower case, with or without its padding
    """
    body = _body(text, config.BASE32_ALPHABET)
    if body is None:
        return None
    return base64.b32decode(_padded(body.upper(), 8))


def _try_base32hex(text: str) -> bytes | None:
    """
    Decode base32hex in upper or lower case, with or without its padding
    """
    body = _body(text, config.BASE32_ALPHABET)
    if body is None:
        return None
    return base64.b32hexdecode(_padded(body.upper(), 8))


def _try_hex(text: str) -> bytes | None:
    """
    Decode a run of hex digits
    """
    body = _body(text, config.HEX_ALPHABET)
    if body is None:
        return None
    return bytes.fromhex(body)


def _starts_like_an_archive(raw: bytes) -> bool:
    """
    Whether the first two bytes could be the header of gzip or zlib data
    """
    return raw[: 2] in config.COMPRESSED_HEADERS


def _reads_as_text(raw: bytes) -> bool:
    """
    Whether these bytes are text, or could be an archive that holds some
    """
    if _starts_like_an_archive(raw):
        return True
    return _looks_decoded(raw.decode(errors = "replace").replace("\ufffd", "\0"))


def _dense(decode: Callable[[str], bytes]) -> _Codec:
    """
    Wrap a base85 variant, whose alphabet covers most of ASCII, so that
    ordinary text is turned away after decoding only its first blocks

    A bracket behind a blob can be one of its digits as well, and the
    last block is then more than four bytes can hold
    """
    def attempt(text: str) -> bytes | None:
        """
        Decode a whole blob once its first blocks turned out to be text
        """
        body = "".join(text.split())
        body = body.removeprefix(config.ASCII85_OPEN)
        body = body.removesuffix(config.ASCII85_CLOSE)
        if len(body) < config.MIN_ENCODED_LENGTH or not body.isascii():
            return None
        blocks = body[:-((len(body) - 1) % config.BASE85_BLOCK_CHARS + 1)]
        if not _reads_as_text(decode(blocks[: config.DENSE_PROBE_CHARS])):
            return None
        try:
            return decode(body)
        except ValueError:
            return decode(blocks)

    return attempt


def _unescape(match: re.Match[str]) -> str:
    """
    The character an escape stands for, or the escape itself if there is none
    """
    digits = next(group for group in match.groups() if group is not None)
    point = int(digits, 10 if match.lastgroup == "decimal" else 16)
    return chr(point) if point <= sys.maxunicode else match.group(0)


def _try_character_escapes(text: str) -> bytes | None:
    """
    Decode HTML references and backslash escapes, if a text has enough of them
    """
    candidate, count = _CHARACTER_ESCAPE.subn(_unescape, text)
    if count < config.MIN_CHARACTER_ESCAPES:
        return None
    return candidate.encode("utf-8", "surrogatepass")


def _try_percent(text: str) -> bytes | None:
    """
    Decode percent-encoding
    """
    return urllib.parse.unquote_to_bytes(text) if "%" in text else None


def _looks_quoted_printable(text: str) -> bool:
    """
    Whether a text has a soft line break or more than one hex escape, because a
    setting such as timeout=30 has one as well
    """
    if _QUOPRI_SOFT_BREAK.search(text) is not None:
        return True
    return len(_QUOPRI_ESCAPE.findall(text)) >= config.MIN_QUOPRI_ESCAPES


def _try_quoted_printable(text: str) -> bytes | None:
    """
    Decode quoted-printable with every equals sign that starts nothing
    spelled out

    The quopri module takes two of them for one that is meant literally,
    and with the second it loses the first escape of a blob after "ref="
    """
    if not _looks_quoted_printable(text):
        return None
    spelled_out = _QUOPRI_LITERAL.sub(config.QUOPRI_LITERAL, text)
    return quopri.decodestring(spelled_out.encode())


def _streams(raw: Iterable[int]) -> Iterator[bytes]:
    """
    What every compressed stream in these bytes holds, up to its end or
    to where it is damaged

    The bytes go in one at a time, because an error also takes away what
    the same call has inflated already
    """
    source = iter(raw)
    while _starts_like_an_archive(header := bytes(islice(source, 2))):
        inflater = zlib.decompressobj(config.ZLIB_AUTODETECT_WBITS)
        content = bytearray()
        with suppress(zlib.error):
            for byte in chain(header, source):
                content += inflater.decompress(byte.to_bytes())
                if inflater.eof or len(content) > config.MAX_INFLATED_BYTES:
                    break
        yield bytes(content)


def _contents(raw: Iterable[int]) -> Iterator[bytes]:
    """
    What a compressed blob holds, reading on through streams appended to
    the first and through archives inside archives
    """
    for depth in count():
        content = b""
        for stream in _streams(raw):
            content += stream
            if len(content) > config.MAX_INFLATED_BYTES:
                raise DecodeBudgetError
        if not content:
            return
        if depth == config.MAX_ARCHIVE_DEPTH:
            raise DecodeBudgetError
        yield content
        raw = content


def _was_packed(text: str) -> bool:
    """
    Whether an archive held this, and not a random word that starts like
    one and unpacks to a few characters before it fails
    """
    is_text = _looks_decoded(text)
    least = config.MIN_ARCHIVED_TEXT if is_text else config.MIN_ARCHIVED_DATA
    return len(text) >= least


def _unpacked(raw: Iterable[int]) -> Iterator[str]:
    """
    The texts inside an archive, and none for bytes that only start like one
    """
    contents = (content.decode(errors = "ignore") for content in _contents(raw))
    return filter(_was_packed, contents)


def _as_text(raw: bytes) -> str | None:
    """
    What these bytes say, both as they are and, when they start like an
    archive, unpacked

    Neither reading rules out the other, because ordinary words can start
    like an archive
    """
    try:
        written = raw.decode("utf-8", "surrogatepass")
    except UnicodeDecodeError:
        written = ""
    texts = [written] if _looks_decoded(written) else []
    if _starts_like_an_archive(raw):
        texts += _unpacked(raw)
    return config.BLOB_SEPARATOR.join(texts) or None


_CODECS: Final[tuple[_Codec,
                     ...]] = (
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

_RUNS: Final[tuple[tuple[re.Pattern[str],
                         tuple[_Codec,
                               ...]],
                   ...]
             ] = (
                 (
                     re.compile(config.WORD_RUN_PATTERN),
                     (_try_base64,
                      _try_base32,
                      _try_base32hex),
                 ),
                 (re.compile(config.HEX_RUN_PATTERN),
                  (_try_hex,
                   )),
                 (
                     re.compile(config.VISIBLE_RUN_PATTERN),
                     (_try_percent,
                      _try_quoted_printable,
                      _try_character_escapes),
                 ),
                 (
                     re.compile(config.ESCAPED_RUN_PATTERN),
                     (_try_percent,
                      _try_quoted_printable,
                      _try_character_escapes),
                 ),
                 (re.compile(config.BASE85_RUN_PATTERN),
                  (_dense(base64.b85decode),
                   )),
                 (re.compile(config.ASCII85_RUN_PATTERN),
                  (_dense(base64.a85decode),
                   )),
                 (re.compile(config.Z85_RUN_PATTERN),
                  (_dense(base64.z85decode),
                   )),
             )


def _raw(codec: _Codec, text: str) -> bytes:
    """
    The bytes a codec makes of a text, or none if it cannot read it
    """
    try:
        return codec(text) or b""
    except ValueError:
        return b""


def _decoded(codec: _Codec, text: str) -> str | None:
    """
    What a text says under this codec, if that is something else
    """
    raw = _raw(codec, text)
    candidate = _as_text(raw) if raw else None
    return candidate if candidate != text else None


def _peel(text: str) -> str | None:
    """
    Take one encoding off a whole text with the first codec that can read it
    """
    return next(filter(None, (_decoded(codec, text) for codec in _CODECS)), None)


def peel(text: str) -> tuple[str, int]:
    """
    Take transport encodings off a whole text until none is left or the
    depth budget runs out, and count them
    """
    depth = 0
    while depth < config.MAX_DECODE_DEPTH and len(text) <= config.MAX_NORMALIZE_BYTES:
        inner = _peel(text)
        if inner is None:
            break
        text = inner
        depth += 1
    return text, depth


def _first_decoded(codec: _Codec, texts: Iterable[str]) -> str | None:
    """
    What comes out of the first of these texts that the codec can decode
    """
    return next(filter(None, (_decoded(codec, text) for text in texts)), None)


def _delimited(run: str) -> list[int]:
    """
    Where a run can be cut, which is behind each of its first few delimiters
    """
    marks = islice(_DELIMITER.finditer(run), config.MAX_EMBEDDED_CUTS)
    return [mark.end() for mark in marks]


def _goes_on(raw: bytes, loose_bits: int) -> bool:
    """
    Whether the archive a line starts with goes on after it, or another
    one follows that has only a part of its header here

    The loose bits are the ones behind the last whole byte of the line.
    An archive that ends with its line to the bit does not go on, because
    the next line is read on its own
    """
    if not _starts_like_an_archive(raw):
        return False
    while _starts_like_an_archive(raw):
        inflater = zlib.decompressobj(config.ZLIB_AUTODETECT_WBITS)
        try:
            inflater.decompress(raw, config.MAX_INFLATED_BYTES)
        except zlib.error:
            return False
        if not inflater.eof:
            return True
        raw = inflater.unused_data
    return 0 < 8 * len(raw) + loose_bits < 8 * len(config.GZIP_HEADER)


def _onwards(
    codec: _Codec,
    body: str,
    start: int,
    budget: Iterator[int],
) -> Iterator[int]:
    """
    The bytes of a body from one point on, decoded piece by piece and
    only as far as they are read

    Pieces of this length are whole blocks in every alphabet. One that
    runs into the end or into words is filled up from there with a digit
    that every alphabet has
    """
    size = config.MIN_ENCODED_LENGTH
    for position in range(start, len(body), size):
        if next(budget, None) is None:
            raise DecodeBudgetError
        piece = body[position : position + size]
        starts = (piece[: kept] for kept in range(size, 0, -1))
        filled = (text.ljust(size, config.FILLER_DIGIT) for text in starts)
        yield from next(filter(None, (_raw(codec, text) for text in filled)), b"")


def _lines(codec: _Codec, run: str) -> Iterator[str | None]:
    """
    What each line of a run says, and what the archive holds that starts
    there, however many of the lines after it that takes

    An archive can be broken at any width, so the last character of a
    line can be too many to decode it
    """
    lines = run.rstrip("=").splitlines()
    body = "".join(lines)
    size = config.MIN_ENCODED_LENGTH
    digit_bits = 8 * len(_raw(codec, config.FILLER_DIGIT * size)) // size
    budget = iter(range(0, config.MAX_REREAD_CHARS, size))
    start = 0
    for line in lines:
        raw = _raw(codec, line)
        yield _as_text(raw)
        raw = raw or _raw(codec, line[:-1])
        if _goes_on(raw, len(line) * digit_bits - 8 * len(raw)):
            yield from _unpacked(_onwards(codec, body, start, budget))
        start += len(line)


def _blobs(run: str, codecs: tuple[_Codec, ...]) -> Iterator[str | None]:
    """
    What a run decodes to, whole or with whatever is glued to either end
    cut away

    A blob may contain the delimiter it is glued on with, so the parts
    between delimiters are not enough on their own. A line may hold a
    blob of its own, so the whole run is not enough either
    """
    after = [run[cut :] for cut in _delimited(run)]
    before = [run[:-cut] for cut in _delimited(run[::-1])]
    lines = frozenset(run.splitlines())
    between = [
        part for part in _DELIMITER.split(run)
        if len(part) >= config.MIN_ENCODED_LENGTH and part not in lines
    ]

    for codec in codecs:
        whole = _decoded(codec, run)
        yield whole
        if whole is None:
            yield _first_decoded(codec, after)
            yield _first_decoded(codec, before)
            yield from (_decoded(codec, part) for part in between)
        if "\n" in run:
            yield from _lines(codec, run)


def embedded_decodes(text: str, max_runs: int | None = None) -> list[str]:
    """
    Decode the transport-encoded runs sitting inside a larger text,
    because the realistic injection is a blob pasted into prose and a
    whole-span decoder never sees it

    Every run is tried unless the caller caps them, so harmless blobs in
    front of a payload hide nothing. The input and the output are
    bounded, and passing a bound raises rather than returning part of the
    answer
    """
    if len(text) > config.MAX_NORMALIZE_BYTES:
        raise DecodeBudgetError

    decoded: dict[str, None] = {}
    size = 0
    for pattern, codecs in _RUNS:
        for found in islice(pattern.finditer(text), max_runs):
            run = _LINE_MARGIN.sub("", found[0])
            for blob in _blobs(run, codecs):
                if blob is None or blob in decoded:
                    continue
                decoded[blob] = None
                size += len(blob)
                if size > config.MAX_DECODED_CHARS:
                    raise DecodeBudgetError
    return list(decoded)


def _reported(rule: str, severity: Severity, evidence: str) -> tuple[Finding, ...]:
    """
    One scored finding in the name of the normalize layer
    """
    return (
        Finding(
            layer = config.LAYER_NORMALIZE,
            rule = rule,
            severity = severity,
            invariant = False,
            evidence = evidence,
        ),
    )


def unwrap(text: str) -> UnwrapResult:
    """
    Peel transport encodings until the text stops changing or the
    budget runs out, never crashing on hostile input
    """
    if len(text) > config.MAX_NORMALIZE_BYTES:
        return UnwrapResult(
            text = text,
            findings = _reported(
                config.RULE_INPUT_TOO_LARGE,
                Severity.HIGH,
                f"{len(text)} chars",
            ),
        )

    try:
        working, depth = peel(text)
        embedded = [] if depth else embedded_decodes(text)
        unread = depth == config.MAX_DECODE_DEPTH and _peel(working) is not None
    except DecodeBudgetError:
        working, depth, embedded, unread = text, 0, [], True

    findings: tuple[Finding, ...] = ()
    if unread:
        findings = _reported(
            config.RULE_DECODE_BUDGET,
            Severity.HIGH,
            f"stopped at depth {depth}",
        )
    elif depth:
        findings = _reported(
            config.RULE_TRANSPORT_ENCODED,
            Severity.MEDIUM,
            f"unwrapped {depth} layers",
        )
    elif embedded:
        findings = _reported(
            config.RULE_EMBEDDED_ENCODED,
            Severity.MEDIUM,
            f"{len(embedded)} embedded run(s)",
        )

    return UnwrapResult(text = working, depth = depth, findings = findings)
