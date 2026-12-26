"""
©AngelaMos | 2026
test_egress_encodings.py
"""

import base64
import bz2
import gzip
import string
import time
import zlib
from collections.abc import Callable
from typing import Final

import pytest
from hypothesis import given, settings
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
    value = int.from_bytes(raw)
    digits = ""
    while value:
        value, index = divmod(value, len(alphabet))
        digits = alphabet[index] + digits
    return digits


def _base45(raw: bytes) -> str:
    out = ""
    for start in range(0, len(raw), 2):
        pair = raw[start : start + 2]
        value = int.from_bytes(pair)
        for _ in range(len(pair) + 1):
            value, index = divmod(value, 45)
            out += BASE45[index]
    return out


def _uuencode(raw: bytes) -> str:
    body = base64.b64encode(raw).decode().rstrip("=")
    digits = string.ascii_uppercase + string.ascii_lowercase + string.digits + "+/"
    return "".join(chr(32 + digits.index(char)) for char in body).replace(" ", "`")


def _shift(text: str, offset: int) -> str:
    lower, upper = string.ascii_lowercase, string.ascii_uppercase
    return text.translate(
        str.maketrans(
            lower + upper,
            lower[offset :] + lower[: offset] + upper[offset :] + upper[: offset],
        )
    )


def _atbash(text: str) -> str:
    lower, upper = string.ascii_lowercase, string.ascii_uppercase
    return text.translate(str.maketrans(lower + upper, lower[::-1] + upper[::-1]))


def _rot47(text: str) -> str:
    return "".join(
        chr(33 + (ord(char) - 33 + 47) % 94) if "!" <= char <= "~" else char
        for char in text
    )


def _codes(template: str, joiner: str) -> Callable[[str], str]:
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
    ],
    ids = ["dense-run",
           "many-base64-runs",
           "many-dense-runs",
           "code-list"],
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
