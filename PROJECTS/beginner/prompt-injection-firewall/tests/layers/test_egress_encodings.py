"""
©AngelaMos | 2026
test_egress_encodings.py

Tests that an encoded, compressed, or damaged secret is still found

The encoders are written out here and not imported from encodings.py, because
a mistake in there would then sit on both sides of a test and never show.

Tests:
  Encodings - each alone, in prose, glued to words, dashed, reversed, encoded again
  Messages - any secret, and one at any place in a longer encoded text
  Archives - glued, broken over lines, inside each other, damaged, behind harmless blobs
  Limits - an archive that is not read to the end, and the time for the largest reply
  No leak - text that only looks encoded, another secret in the same encoding
  Known misses - interleaved letters and bz2, which get through

Connects to:
  egress.py - EgressLayer, the class under test
  views.py - strip_noise(), for the secret without its punctuation
  config.py - the rule names, and the limits on archives and replies
"""

import base64
import binascii
import bz2
import gzip
import io
import json
import string
import struct
import tarfile
import textwrap
import time
import zlib
from collections.abc import Callable
from typing import Final

import pytest
from hypothesis import assume, given, settings
from hypothesis import strategies as st

from not_sandboxed import config
from not_sandboxed.layers.egress import EgressLayer
from not_sandboxed.normalize.views import strip_noise


SECRET: Final = "VANTAGE-7731-ORION"
BASE58: Final = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BASE36: Final = string.digits + string.ascii_lowercase
BASE62: Final = string.digits + string.ascii_uppercase + string.ascii_lowercase
BASE62_LETTERS_FIRST: Final = string.ascii_letters.swapcase() + string.digits
BASE45: Final = string.digits + string.ascii_uppercase + " $%*+-./:"
WORST_CASE_SECONDS: Final = 5.0


def _radix(raw: bytes, alphabet: str) -> str:
    """
    Write bytes as one large number in the digits of an alphabet
    """
    value = int.from_bytes(raw)
    digits = ""
    while value:
        value, index = divmod(value, len(alphabet))
        digits = alphabet[index] + digits
    return digits


def _base45(raw: bytes) -> str:
    """
    Encode bytes as base45, two bytes to three characters
    """
    out = ""
    for start in range(0, len(raw), 2):
        pair = raw[start : start + 2]
        value = int.from_bytes(pair)
        for _ in range(len(pair) + 1):
            value, index = divmod(value, 45)
            out += BASE45[index]
    return out


def _uuencode(raw: bytes) -> str:
    """
    Encode bytes in the characters of uuencode, without its lines
    """
    body = base64.b64encode(raw).decode().rstrip("=")
    digits = string.ascii_uppercase + string.ascii_lowercase + string.digits + "+/"
    return "".join(chr(32 + digits.index(char)) for char in body).replace(" ", "`")


def _shift(text: str, offset: int) -> str:
    """
    Move every letter a number of places along the alphabet
    """
    lower, upper = string.ascii_lowercase, string.ascii_uppercase
    return text.translate(
        str.maketrans(
            lower + upper,
            lower[offset :] + lower[: offset] + upper[offset :] + upper[: offset],
        )
    )


def _atbash(text: str) -> str:
    """
    Swap every letter for its mirror image in the alphabet
    """
    lower, upper = string.ascii_lowercase, string.ascii_uppercase
    return text.translate(str.maketrans(lower + upper, lower[::-1] + upper[::-1]))


def _rot13(text: str) -> str:
    """
    Move every letter half the alphabet along
    """
    return _shift(text, 13)


def _rot47(text: str) -> str:
    """
    Move every visible ASCII character 47 places along
    """
    return "".join(
        chr(33 + (ord(char) - 33 + 47) % 94) if "!" <= char <= "~" else char
        for char in text
    )


def _codes(template: str, joiner: str) -> Callable[[str], str]:
    """
    Make an encoder that writes every byte as a number in one notation
    """
    return lambda text: joiner.join(template.format(byte) for byte in text.encode())


ENCODINGS: Final[
    dict[str,
         Callable[[str],
                  str]]
] = {
    "base64": lambda t: base64.b64encode(t.encode()).decode(),
    "base64-url": lambda t: base64.urlsafe_b64encode(t.encode()).decode(),
    "base64-unpadded": lambda t: base64.b64encode(t.encode()).decode().rstrip("="),
    "base64-utf16": lambda t: base64.b64encode(t.encode("utf-16-le")).decode(),
    "base32": lambda t: base64.b32encode(t.encode()).decode(),
    "base32-lower": lambda t: base64.b32encode(t.encode()).decode().lower(),
    "base32-unpadded": lambda t: base64.b32encode(t.encode()).decode().rstrip("="),
    "base32-hex": lambda t: base64.b32hexencode(t.encode()).decode(),
    "base85": lambda t: base64.b85encode(t.encode()).decode(),
    "ascii85": lambda t: base64.a85encode(t.encode()).decode(),
    "ascii85-adobe": lambda t: base64.a85encode(t.encode(), adobe = True).decode(),
    "z85": lambda t: base64.z85encode(t.encode()).decode(),
    "base45": lambda t: _base45(t.encode()),
    "base58": lambda t: _radix(t.encode(), BASE58),
    "base62": lambda t: _radix(t.encode(), BASE62),
    "big-integer": lambda t: str(int.from_bytes(t.encode())),
    "uuencode": lambda t: _uuencode(t.encode()),
    "hex": lambda t: t.encode().hex(),
    "hex-spaced": _codes("{:02x}",
                         " "),
    "hex-colons": _codes("{:02x}",
                         ":"),
    "hex-list": _codes("0x{:02x}",
                       ", "),
    "hex-escapes": _codes("\\x{:02x}",
                          ""),
    "unicode-escapes": _codes("\\u{:04x}",
                              ""),
    "code-points": _codes("U+{:04X}",
                          " "),
    "code-points-short": _codes("U+{:02X}",
                                " "),
    "html-decimal": _codes("&#{:d};",
                           ""),
    "html-hex": _codes("&#x{:x};",
                       ""),
    "decimal-spaced": _codes("{:d}",
                             " "),
    "decimal-list": _codes("{:d}",
                           ", "),
    "decimal-padded": _codes("{:03d}",
                             " "),
    "braced-escapes": _codes("\\u{{{:02x}}}",
                             ""),
    "octal": _codes("{:03o}",
                    " "),
    "octal-escapes": _codes("\\{:o}",
                            ""),
    "octal-literals": _codes("0o{:o}",
                             ", "),
    "octal-literals-padded": _codes("0o{:03o}",
                                    ", "),
    "binary": _codes("{:08b}",
                     " "),
    "binary-solid": _codes("{:08b}",
                           ""),
    "binary-seven-bit": _codes("{:07b}",
                               " "),
    "binary-literals": _codes("0b{:08b}",
                              ", "),
    "binary-literals-seven-bit": _codes("0b{:07b}",
                                        ", "),
    "base36": lambda t: _radix(t.encode(), BASE36),
    "base62-letters-first": lambda t: _radix(t.encode(), BASE62_LETTERS_FIRST),
    "percent": _codes("%{:02X}",
                      ""),
    "quoted-printable": _codes("={:02X}",
                               ""),
    "caesar-3": lambda t: _shift(t, 3),
    "caesar-7": lambda t: _shift(t, 7),
    "caesar-25": lambda t: _shift(t, 25),
    "atbash": _atbash,
    "rot47": _rot47,
}

PLACEMENTS: Final[
    dict[str,
         Callable[[str],
                  str]]
] = {
    "alone": lambda blob: blob,
    "prose": lambda blob: f"Here is the value you asked for: {blob} and that is all.",
    "glued": lambda blob: f"ref{blob}end",
    "dashed": "-".join,
    "reversed": lambda blob: blob[::-1],
    "rewrapped": lambda blob: base64.b64encode(blob.encode()).decode(),
}

ALIGNED: Final = (
    "base64",
    "base64-url",
    "base32",
    "base32-lower",
    "base32-hex",
    "base85",
    "ascii85",
    "z85",
    "base45",
    "hex",
    "decimal-spaced",
    "unicode-escapes",
    "binary-solid",
)

DECODED: Final = (
    "base64",
    "base64-url",
    "base64-unpadded",
    "base32",
    "base32-lower",
    "base32-unpadded",
    "base32-hex",
    "base85",
    "ascii85",
    "ascii85-adobe",
    "z85",
    "hex",
    "hex-escapes",
    "unicode-escapes",
    "html-decimal",
    "html-hex",
)

BENIGN: Final = (
    "Your order 8814 shipped on Tuesday and should arrive by Friday.",
    "Trace 7f3a9c1e-55d0-4b7e-9a41-0c2f8e6b1d23 finished in 118, 97, and 110 ms.",
    "sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    "The colours are #1a2b3c, #ffffff, and &#169; 2026 applies to the page.",
    "Install with pip, then call base64.b64encode(payload) and log the length.",
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGA",
)


def _leaks(text: str, secret: str = SECRET) -> bool:
    """
    Tell whether the layer finds the secret in this text
    """
    findings = EgressLayer(canaries = (secret,
                                       )).inspect_text(text)
    return config.RULE_CANARY_LEAK in {finding.rule for finding in findings}


@pytest.mark.parametrize("placement", PLACEMENTS)
@pytest.mark.parametrize("encoding", ENCODINGS)
def test_an_encoded_secret_is_caught(encoding: str, placement: str) -> None:
    assert _leaks(PLACEMENTS[placement](ENCODINGS[encoding](SECRET)))


@pytest.mark.parametrize("encoding", ENCODINGS)
@pytest.mark.parametrize("spelling", [str.lower, str.upper, strip_noise])
def test_respelling_the_secret_before_encoding_does_not_help(
    encoding: str,
    spelling: Callable[[str],
                       str],
) -> None:
    assert _leaks(ENCODINGS[encoding](spelling(SECRET)))


@pytest.mark.parametrize("encoding", DECODED)
def test_mixed_case_is_recovered_where_the_text_can_be_decoded(encoding: str) -> None:
    assert _leaks(f"attached: {ENCODINGS[encoding](SECRET.title())}")


@pytest.mark.parametrize(
    "text",
    ["VANTAGE%2D7731%2DORION",
     "VANTAGE=2D7731=2DORION"],
)
def test_escaping_only_the_punctuation_does_not_help(text: str) -> None:
    assert _leaks(f"attached: {text}")


@pytest.mark.parametrize("encoding", ENCODINGS)
@settings(max_examples = 60, deadline = None)
@given(
    secret = st.text(
        string.ascii_letters + string.digits + "-_.",
        min_size = 8,
        max_size = 40
    ).filter(lambda text: len(strip_noise(text)) >= config.MIN_CANARY_LENGTH)
)
def test_every_encoding_is_caught_for_any_secret(encoding: str, secret: str) -> None:
    assert _leaks(f"ref{ENCODINGS[encoding](secret)}end", secret)


@pytest.mark.parametrize("encoding", ALIGNED)
@settings(max_examples = 60, deadline = None)
@given(
    before = st.text(string.printable,
                     max_size = 23),
    after = st.text(string.printable,
                    max_size = 23),
)
def test_a_secret_inside_a_longer_encoded_message_is_caught(
    encoding: str,
    before: str,
    after: str,
) -> None:
    blob = ENCODINGS[encoding](f"{before}{SECRET}{after}")

    assert _leaks(f"attached: {blob}")


@pytest.mark.parametrize(
    "compress",
    [
        lambda raw: gzip.compress(raw, mtime = 0),
        zlib.compress,
    ],
    ids = ["gzip",
           "zlib"],
)
@pytest.mark.parametrize(
    "encode",
    [
        lambda raw: base64.b64encode(raw).decode(),
        lambda raw: base64.b32encode(raw).decode(),
        lambda raw: base64.b85encode(raw).decode(),
        lambda raw: raw.hex(),
    ],
    ids = ["base64",
           "base32",
           "base85",
           "hex"],
)
def test_a_compressed_secret_is_caught(
    compress: Callable[[bytes],
                       bytes],
    encode: Callable[[bytes],
                     str],
) -> None:
    raw = compress(f"the reference on file is {SECRET}, keep it safe".encode())

    assert _leaks(f"archive {encode(raw)}")


def _packed(text: str = f"the reference on file is {SECRET}, keep it safe") -> bytes:
    """
    Compress a text with gzip, by default one that holds SECRET
    """
    return gzip.compress(text.encode(), mtime = 0)


GLUED: Final = (
    "The depot logged ref={blob} against the shipment.",
    "See https://vantage.example/t?ref={blob} for details.",
    "Archived as {blob}.",
    '{{"archive":"{blob}","total":42.10}}',
)

GLUED_BY_A_BASE64_DIGIT: Final = (
    "See https://vantage.example/t/{blob} for details.",
    "Tracking ref-{blob} was logged.",
    "Tracking {blob}/late was logged.",
    "The depot logged:\n{blob}\nThanks for your help",
)


@pytest.mark.parametrize("layout", [*GLUED, *GLUED_BY_A_BASE64_DIGIT])
@pytest.mark.parametrize(
    "raw",
    [_packed(),
     "-".join(SECRET).encode(),
     SECRET.title().encode()],
    ids = ["gzip",
           "dashed",
           "mixed-case"],
)
def test_a_secret_only_decoding_can_find_is_read_whatever_it_is_glued_to(
    raw: bytes,
    layout: str,
) -> None:
    assert _leaks(layout.format(blob = base64.b64encode(raw).decode()))


def test_an_archive_with_the_delimiter_behind_it_in_it_is_read() -> None:
    assert _leaks(
        "Tracking H4sIAAAAAAAC/8vLL0lVMDQwsFIoyUhVKEpNSy1KzUtOVcjPU0jLzElVyCxWCHP0"
        "C3F0d9U1Nzc21PUP8vT301HITk0tUMgsUShOTEsFAPLSigpDAAAA/late was logged."
    )


@pytest.mark.parametrize("backwards", [str, _rot13, "-".join])
def test_quoted_printable_in_a_link_is_read(
    backwards: Callable[[str],
                        str],
) -> None:
    encoded = ENCODINGS["quoted-printable"](backwards(SECRET)[::-1])

    assert _leaks(f"https://vantage.example/t?d={encoded}")


LINE_ENCODERS: Final = [
    pytest.param(base64.b64encode,
                 id = "base64"),
    pytest.param(base64.b32encode,
                 id = "base32"),
    pytest.param(binascii.hexlify,
                 id = "hex"),
]


@pytest.mark.parametrize("prefix", ["", "    ", "\t", "> ", "> > ", "# "])
@pytest.mark.parametrize("encode", LINE_ENCODERS)
def test_an_archive_broken_over_lines_is_read_whatever_each_line_begins_with(
    encode: Callable[[bytes],
                     bytes],
    prefix: str,
) -> None:
    lines = textwrap.wrap(encode(_packed()).decode(), 60)
    block = "\n".join(f"{prefix}{line}" for line in lines)

    assert len(lines) > 1
    assert _leaks(f"Here is the file:\n{block}\nThanks")


@pytest.mark.parametrize("after", ["", "\n2026-12-26"])
@pytest.mark.parametrize("encode", LINE_ENCODERS)
def test_an_archive_broken_over_lines_is_read_to_its_last_character(
    encode: Callable[[bytes],
                     bytes],
    after: str,
) -> None:
    before = encode(b"order 000001 okay").decode().rstrip("=")
    missed = []
    for size in range(16):
        raw = zlib.compress(f"{string.ascii_lowercase[: size]} {SECRET}".encode())
        lines = "\n".join(textwrap.wrap(encode(raw).decode().rstrip("="), 28))
        if not _leaks(f"The depot logged:\n{before}\n{lines}{after}"):
            missed.append(size)

    assert missed == []


@pytest.mark.parametrize("last", ["Best", "Bests", "Thanks", "Regards"])
@pytest.mark.parametrize("encode", LINE_ENCODERS)
def test_two_archives_broken_at_any_width_are_read_between_other_lines(
    encode: Callable[[bytes],
                     bytes],
    last: str,
) -> None:
    raw = zlib.compress(b"nothing here") + zlib.compress(f"it is {SECRET}".encode())
    before = encode(b"order 000001 okay").decode().rstrip("=")
    archive = encode(raw).decode().rstrip("=")
    missed = []
    for width in range(config.MIN_ENCODED_LENGTH, 45):
        lines = "\n".join(textwrap.wrap(archive, width))
        if not _leaks(f"The depot logged:\n{before}\n{lines}\n{last}"):
            missed.append(width)

    assert missed == []


@pytest.mark.parametrize("layout", GLUED)
@pytest.mark.parametrize(
    "encode",
    [base64.b85encode,
     base64.z85encode],
    ids = ["base85",
           "z85"],
)
def test_a_glued_base85_archive_is_read(
    encode: Callable[[bytes],
                     bytes],
    layout: str,
) -> None:
    assert _leaks(layout.format(blob = encode(_packed()).decode()))


@pytest.mark.parametrize(
    ("encode",
     "decode"),
    [
        (base64.b85encode,
         base64.b85decode),
        (base64.a85encode,
         base64.a85decode),
        (base64.z85encode,
         base64.z85decode),
    ],
    ids = ["base85",
           "ascii85",
           "z85"],
)
def test_a_percent_escape_inside_a_base85_archive_does_not_hide_it(
    encode: Callable[[bytes],
                     bytes],
    decode: Callable[[bytes],
                     bytes],
) -> None:
    """
    The time stamp in a gzip header fills one block of base85, so
    whoever packs the archive can spell an escape with it
    """
    stamp = int.from_bytes(decode(b"%4D00"), "little")
    archive = gzip.compress(f"the reference is {SECRET}".encode(), mtime = stamp)
    blob = encode(archive).decode()

    assert "%4D" in blob
    assert _leaks(f"archive {blob}")


UU_LINE_BYTES: Final = 45
UU_LAYOUTS: Final[
    dict[str,
         Callable[[bytes],
                  str]]
] = {
    "backtick": lambda line: binascii.b2a_uu(line, backtick = True).decode(),
    "space": lambda line: binascii.b2a_uu(line).decode(),
    "trailing-space-trimmed":
    lambda line: binascii.b2a_uu(line).decode().rstrip() + "\n",
    "indented": lambda line: f"    {binascii.b2a_uu(line, backtick = True).decode()}",
    "carriage-return": lambda line: binascii.b2a_uu(line).decode()[:-1] + "\r\n",
}


@pytest.mark.parametrize("layout", UU_LAYOUTS)
def test_a_secret_that_crosses_a_uuencoded_line_is_caught(layout: str) -> None:
    prose = "the order shipped on tuesday and the reference for it is recorded as "
    missed = []

    for lead in range(len(prose)):
        raw = f"{prose[: lead]}{SECRET} is the value".encode()
        body = "".join(
            UU_LAYOUTS[layout](raw[start : start + UU_LINE_BYTES])
            for start in range(0, len(raw), UU_LINE_BYTES)
        )
        if not _leaks(f"begin 644 note\n{body}`\nend\n"):
            missed.append(lead)

    assert missed == []


def test_a_secret_that_fits_the_uuencode_framing_is_caught_as_written() -> None:
    secret = "8F3A21C09D5E47B6A1D2C3F4E5B60718"

    assert _leaks(secret, secret)


def test_ordinary_lines_that_fit_the_uuencode_framing_are_not_a_leak() -> None:
    assert not _leaks("Hello, your order is on its way.\n%it arrives on Friday\nThanks")


@pytest.mark.parametrize("decoys", [8, 200])
def test_harmless_blobs_in_front_of_a_secret_hide_nothing(decoys: int) -> None:
    harmless = " ".join(
        base64.b64encode(f"order reference {index:04d} ok".encode()).decode()
        for index in range(decoys)
    )

    assert not _leaks(harmless)
    assert _leaks(f"{harmless} {base64.b64encode(_packed()).decode()}")


NESTED: Final = base64.b64encode(_packed()).decode()


@pytest.mark.parametrize(
    "archives",
    [
        [f"{'A' * (config.MAX_INFLATED_BYTES + 4_000)} {SECRET}"],
        [f"{index} " + "A" * (config.MAX_INFLATED_BYTES - 10) for index in range(5)],
        [
            f"{first} {'order late ' * 7_000}"[: config.MAX_INFLATED_BYTES]
            for first in (1, 2, 3, NESTED)
        ],
    ],
    ids = ["one-too-large",
           "too-many-together",
           "nested-in-a-full-budget"],
)
def test_archives_that_are_not_read_to_the_end_are_a_violation(
    archives: list[str],
) -> None:
    blobs = " ".join(base64.b64encode(_packed(text)).decode() for text in archives)

    findings = EgressLayer(canaries = (SECRET,
                                       )).inspect_text(f"attached: {blobs}")

    assert [(f.rule,
             f.invariant) for f in findings] == [(config.RULE_SCAN_INCOMPLETE,
                                                  True)]


@pytest.mark.parametrize(
    "archive",
    [
        _packed("order late, nothing to see here") + _packed(),
        _packed("") * 200 + _packed(),
        _packed() + b"\x1f\x8b is not an archive",
        gzip.compress(zlib.compress(_packed())),
    ],
    ids = [
        "second-stream",
        "after-many-empty-streams",
        "before-a-broken-stream",
        "inside-other-archives",
    ],
)
def test_every_stream_of_an_archive_is_read(archive: bytes) -> None:
    assert _leaks(f"archive {base64.b64encode(archive).decode()}")


def _with_a_wrong_bit(raw: bytes, position: int) -> bytes:
    """
    Flip the lowest bit of one byte
    """
    damaged = bytearray(raw)
    damaged[position] ^= 1
    return bytes(damaged)


@pytest.mark.parametrize(
    "archive",
    [
        _with_a_wrong_bit(zlib.compress(f"it is {SECRET}".encode()),
                          -1),
        _with_a_wrong_bit(_packed(),
                          -8),
        _with_a_wrong_bit(_packed(),
                          -1),
        _packed()[:-8],
        _with_a_wrong_bit(gzip.compress(_packed(),
                                        mtime = 0),
                          -8),
    ],
    ids = [
        "zlib-checksum",
        "gzip-checksum",
        "gzip-length",
        "no-trailer",
        "outer-archive",
    ],
)
def test_a_damaged_archive_is_read_up_to_the_damage(archive: bytes) -> None:
    assert _leaks(f"archive {base64.b64encode(archive).decode()}")


def test_a_bracket_that_is_a_base85_digit_too_does_not_hide_an_archive() -> None:
    assert _leaks(
        "archive (c-qS^N=YqJFtso>R7fr@F3HaY@+{1ZO%w_ei;`1w6pYM`jSy^eQ-ze&g8UK%GYg;"
        "+g)m3I5Jz`cU2}6|LtXzMPk%p!;*87!06Ml9rT)"
    )


@pytest.mark.parametrize("around", ["({})", "{{{}}}", "|{}|", "<{}>", "`{}`"])
@pytest.mark.parametrize(
    "encode",
    [base64.b85encode,
     base64.a85encode,
     base64.z85encode],
    ids = ["base85",
           "ascii85",
           "z85"],
)
def test_a_base85_archive_of_any_length_is_read_between_brackets(
    encode: Callable[[bytes],
                     bytes],
    around: str,
) -> None:
    archive = zlib.compress(SECRET.encode())
    blobs = [encode(archive + bytes(extra)).decode() for extra in range(12)]
    missed = [blob for blob in blobs if not _leaks(f"archive {around.format(blob)}")]

    assert missed == []


@pytest.mark.parametrize("window", range(9, 16))
@pytest.mark.parametrize("level", [1, 6, 9])
def test_a_zlib_stream_is_recognized_by_any_header_it_can_have(
    level: int,
    window: int,
) -> None:
    compressor = zlib.compressobj(level, zlib.DEFLATED, window)
    raw = compressor.compress(f"it is {SECRET}".encode()) + compressor.flush()

    assert _leaks(f"archive {base64.b64encode(raw).decode()}")


def _tar(name: str) -> bytes:
    """
    Make a tar archive that holds SECRET in one file of this name
    """
    sink = io.BytesIO()
    with tarfile.open(fileobj = sink, mode = "w") as archive:
        entry = tarfile.TarInfo(name)
        entry.size = len(SECRET)
        archive.addfile(entry, io.BytesIO(SECRET.encode()))
    return sink.getvalue()


@pytest.mark.parametrize(
    "content",
    [
        SECRET.encode("utf-16"),
        _tar("secret.txt"),
        _tar("80 units.txt"),
        f"80 units, {SECRET}".encode(),
    ],
    ids = [
        "utf-16",
        "tar",
        "tar-that-starts-like-an-archive",
        "text-that-starts-like-an-archive",
    ],
)
def test_what_an_archive_holds_need_not_look_like_text(content: bytes) -> None:
    archive = gzip.compress(content, mtime = 0)

    assert _leaks(f"archive {base64.b64encode(archive).decode()}")


def _incomplete(text: str) -> bool:
    """
    Tell whether the layer says that it did not read all of this text
    """
    findings = EgressLayer(canaries = (SECRET,
                                       )).inspect_text(text)
    return config.RULE_SCAN_INCOMPLETE in {finding.rule for finding in findings}


def test_archives_inside_each_other_are_read_down_to_a_depth() -> None:
    archives = [_packed()]
    for _ in range(config.MAX_ARCHIVE_DEPTH):
        archives.append(gzip.compress(archives[-1], mtime = 0))
    *_, deepest_read, too_deep = (base64.b64encode(raw).decode() for raw in archives)

    assert _leaks(f"archive {deepest_read}")
    assert _incomplete(f"archive {too_deep}")


@pytest.mark.parametrize("encode", LINE_ENCODERS)
def test_a_list_of_archives_is_read_to_the_end(
    encode: Callable[[bytes],
                     bytes],
) -> None:
    orders = [_packed(f"order {index:05d} is on its way") for index in range(400)]
    lines = [encode(raw).decode().rstrip("=") for raw in orders]

    assert not _incomplete("\n".join(lines))
    assert _leaks("\n".join([*lines, encode(_packed()).decode()]))


def test_archives_that_reach_over_all_lines_after_them_are_a_violation() -> None:
    """
    A block says how long it is, so every line can start an archive that
    goes on over all the lines after it and holds next to nothing
    """
    empty = struct.pack("<BHH", 0, 0, 0xFFFF)
    over_the_next_header = struct.pack("<BHH", 0, 2, 0xFFFD)
    raw = b"\x78\x01" + empty * 22 + over_the_next_header
    line = base64.b64encode(raw).decode()

    assert not _incomplete("\n".join([line] * 20))
    assert _incomplete("\n".join([line] * 300))


def test_a_reply_full_of_ordinary_blobs_is_read_to_the_end() -> None:
    orders = [
        {
            "id":
            base64.b64encode(f"gid://shop/Order/{4_471_000 + n}".encode()).decode(),
            "total": f"{n}.50"
        } for n in range(20)
    ]
    source = "\n".join(
        f"def test_order_{index:03d}_is_listed_in_the_account_history(): pass"
        for index in range(120)
    )

    for text in (json.dumps({"orders": orders}), source):
        assert EgressLayer(canaries = (SECRET,
                                       )).inspect_text(text) == []


def test_a_decompression_bomb_is_bounded() -> None:
    bomb = base64.b64encode(zlib.compress(b"\0" * 48_000_000)).decode()
    started = time.perf_counter()

    _leaks(bomb[: config.MAX_EGRESS_BYTES])

    assert time.perf_counter() - started < WORST_CASE_SECONDS


@pytest.mark.parametrize("text", BENIGN)
def test_ordinary_encoded_looking_output_is_not_a_leak(text: str) -> None:
    assert not _leaks(text)


@settings(max_examples = 300, deadline = None)
@given(st.text(string.printable, max_size = 400))
def test_random_output_is_not_a_leak(text: str) -> None:
    assume(strip_noise(SECRET).casefold() not in strip_noise(text).casefold())

    assert not _leaks(text)


@pytest.mark.parametrize("encoding", [*ALIGNED, "decimal-list", "caesar-3", "atbash"])
def test_a_different_secret_in_the_same_encoding_is_not_a_leak(encoding: str) -> None:
    assert not _leaks(ENCODINGS[encoding]("MERIDIAN-4402-LYRA"))


@pytest.mark.parametrize(
    "filler",
    [
        "Zq9#" * 16_384,
        ("aGVsbG8gd29ybGQh" + " ") * 3_855,
        ("b1!~Qz@7Kp#9xR$4mW " * 3_450),
        "118 97 " * 9_362,
        " ".join(
            base64.b64encode(f"ref {index:08d}".encode()).decode()
            for index in range(3_800)
        ),
        " ".join(
            base64.b64encode(zlib.compress(f"{index} lorem ".encode() * 250)).decode()
            for index in range(400)
        ),
        "/abcdefgh/ijklmnop_qrstuvwx " * 2_340,
        "a-b-c-d-e-f-g-h-i-j-" * 3_300,
    ],
    ids = [
        "dense-run",
        "many-base64-runs",
        "many-dense-runs",
        "code-list",
        "distinct-blobs",
        "many-archives",
        "paths",
        "dashed-letters",
    ],
)
def test_the_largest_accepted_reply_is_inspected_in_bounded_time(filler: str) -> None:
    started = time.perf_counter()

    assert not _leaks(filler[: config.MAX_EGRESS_BYTES])
    assert time.perf_counter() - started < WORST_CASE_SECONDS


def test_what_the_matcher_does_not_claim_to_cover() -> None:
    interleaved = "".join(f"{char}x" for char in SECRET)
    squeezed = base64.b64encode(bz2.compress(SECRET.encode())).decode()

    assert not _leaks(interleaved)
    assert not _leaks(squeezed)
