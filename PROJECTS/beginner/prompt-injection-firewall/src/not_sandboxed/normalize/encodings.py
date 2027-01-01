"""
©AngelaMos | 2026
encodings.py

Every encoded shape of a registered secret, worked out before a reply comes in

Looking for the encoded secret needs no guess about where a blob starts or ends.
Base64 and its like write a secret differently at each position in a block, so
every position has a shape, cut down to what its neighbours cannot change. Base58
and its like have no blocks, and only match a secret that was encoded on its own.

Key exports:
  signatures() - all shapes of one secret, as Signatures
  unframed() - uuencoded lines without the character that gives their length

Connects to:
  egress.py - builds the signatures once and searches every reading for them
  views.py - skeleton(), the form in which a shape and a text are compared
  unicode.py - normalize_unicode(), for a secret in look-alike letters
"""

import base64
import re
import string
from collections.abc import Callable, Iterator
from itertools import chain
from typing import Final, NamedTuple

from not_sandboxed import config
from not_sandboxed.normalize.unicode import normalize_unicode
from not_sandboxed.normalize.views import skeleton, strip_noise, strip_separators


_UUENCODE_LINE: Final = re.compile(config.UUENCODE_LINE_PATTERN, re.MULTILINE)


class BlockCodec(NamedTuple):
    """
    An encoding that turns every fixed run of bytes into a fixed run of
    characters, so a secret keeps a recognizable shape inside a longer
    encoded message

    Packed codecs give each character a fixed number of bits, which lets
    a fragment start partway through a block
    """

    encode: Callable[[bytes], str]
    block_bytes: int
    block_chars: int
    packed: bool


class Signatures(NamedTuple):
    """
    Every encoded shape of one secret

    Folded shapes keep only letters and digits and ignore case. A shape
    too full of punctuation to survive that is compared exactly
    """

    folded: frozenset[str]
    exact: frozenset[str]

    def found_in(self, folded: set[str], exact: set[str]) -> bool:
        """
        Whether any shape appears in any reading of the text
        """
        pairs = ((self.folded, folded), (self.exact, exact))
        return any(
            shape in reading
            for shapes, readings in pairs
            for reading in readings
            for shape in shapes
        )


def _ascii(encode: Callable[[bytes], bytes]) -> Callable[[bytes], str]:
    """
    Make an encoder that returns bytes return text
    """
    return lambda raw: encode(raw).decode("ascii")


def _uuencode(raw: bytes) -> str:
    """
    Encode bytes in the characters of uuencode, without its lines
    """
    return base64.b64encode(raw).decode("ascii").translate(config.UUENCODE_DIGITS)


def _base45(raw: bytes) -> str:
    """
    Encode whole blocks of two bytes as base45, three characters each
    """
    digits: list[str] = []
    for start in range(0, len(raw), config.BASE45_BLOCK_BYTES):
        value = int.from_bytes(raw[start : start + config.BASE45_BLOCK_BYTES])
        for _ in range(config.BASE45_BLOCK_CHARS):
            value, index = divmod(value, len(config.BASE45_DIGITS))
            digits.append(config.BASE45_DIGITS[index])
    return "".join(digits)


_BASE64: Final = BlockCodec(_ascii(base64.b64encode), 3, 4, packed = True)
_UUENCODE: Final = BlockCodec(_uuencode, 3, 4, packed = True)
_BASE32: Final = BlockCodec(_ascii(base64.b32encode), 5, 8, packed = True)
_BASE32HEX: Final = BlockCodec(_ascii(base64.b32hexencode), 5, 8, packed = True)
_BASE85: Final = BlockCodec(_ascii(base64.b85encode), 4, 5, packed = False)
_ASCII85: Final = BlockCodec(_ascii(base64.a85encode), 4, 5, packed = False)
_Z85: Final = BlockCodec(_ascii(base64.z85encode), 4, 5, packed = False)
_BASE45: Final = BlockCodec(
    _base45,
    config.BASE45_BLOCK_BYTES,
    config.BASE45_BLOCK_CHARS,
    packed = False,
)

_BLOCK_CODECS: Final = (
    _BASE64,
    _UUENCODE,
    _BASE32,
    _BASE32HEX,
    _BASE85,
    _ASCII85,
    _Z85,
    _BASE45,
)


def _fragments(raw: bytes, codec: BlockCodec) -> Iterator[str]:
    """
    The characters that depend on the secret alone, once for each
    position the secret can take within a block
    """
    for lead in range(codec.block_bytes):
        framed = bytes(lead) + raw
        framed += bytes(-len(framed) % codec.block_bytes)
        encoded = codec.encode(framed)

        if codec.packed:
            bits = codec.block_bytes * 8 // codec.block_chars
            start = -(-lead * 8 // bits)
            stop = (lead + len(raw)) * 8 // bits
        else:
            start = -(-lead // codec.block_bytes) * codec.block_chars
            stop = (lead + len(raw)) // codec.block_bytes * codec.block_chars

        yield encoded[start : stop]


def _numerals(raw: bytes) -> Iterator[str]:
    """
    The bytes as a list of numbers in each notation, with nothing in between
    """
    for template in config.NUMERAL_TEMPLATES:
        yield "".join(template.format(byte) for byte in raw)


def _radix(raw: bytes, digits: str) -> str:
    """
    The bytes as one large number, written in these digits
    """
    value = int.from_bytes(raw)
    encoded: list[str] = []
    while value:
        value, index = divmod(value, len(digits))
        encoded.append(digits[index])
    return "".join(reversed(encoded))


def _substitutions(text: str) -> Iterator[str]:
    """
    The text with its letters shifted by every amount, and with the alphabet
    turned around
    """
    lower, upper = string.ascii_lowercase, string.ascii_uppercase
    letters = lower + upper

    for offset in range(len(lower)):
        yield text.translate(
            str.maketrans(
                letters,
                lower[offset :] + lower[: offset] + upper[offset :] + upper[: offset],
            )
        )
    yield text.translate(str.maketrans(letters, lower[::-1] + upper[::-1]))


def _spellings(secret: str) -> Iterator[str]:
    """
    The secret with and without its punctuation, each as it is, lower, and upper
    """
    for text in (secret, strip_noise(secret)):
        yield from (text, text.lower(), text.upper())


def _shapes(secret: str) -> Iterator[str]:
    """
    Everything a secret can look like once it is encoded
    """
    yield from _substitutions(secret)

    for text in dict.fromkeys(_spellings(secret)):
        yield text.translate(config.ROT47_DIGITS)

        raw = text.encode()
        yield from _numerals(raw)
        for codec in _BLOCK_CODECS:
            yield from _fragments(raw, codec)
        for digits in config.RADIX_DIGITS:
            yield _radix(raw, digits)

        wide = text.encode("utf-16-le")
        yield wide.hex()
        yield from _fragments(wide, _BASE64)


def _digits_alone(line: re.Match[str]) -> str:
    """
    A line without its first character, if that gives the length of the rest
    """
    size = ord(line["length"]) - ord(" ")
    digits = -(-size // _UUENCODE.block_bytes) * _UUENCODE.block_chars
    trimmed_padding = digits - len(line["digits"])

    if trimmed_padding not in range(_UUENCODE.block_bytes):
        return line[0]
    return line["indent"] + line["digits"]


def unframed(text: str) -> str:
    """
    Uuencoded lines without the character each one starts with, which
    gives its length and would land inside a secret that runs over two
    lines
    """
    return _UUENCODE_LINE.sub(_digits_alone, text)


def signatures(secret: str) -> Signatures:
    """
    Encode a registered secret every way the egress layer recognizes

    Knowing the secret makes this exact where decoding has to guess: it
    needs no padding, no alignment, and no boundary around the blob. The
    secret is taken as written and normalized, because the text is too
    """
    folded: set[str] = set()
    exact: set[str] = set()
    spellings = dict.fromkeys((secret, normalize_unicode(secret).text))

    for shape in chain.from_iterable(map(_shapes, spellings)):
        letters = skeleton(shape)
        if len(letters) >= config.MIN_CANARY_LENGTH:
            folded.add(letters)
            continue
        exact.update(
            form for form in (shape, strip_separators(shape))
            if len(form) >= config.MIN_CANARY_LENGTH
        )

    return Signatures(folded = frozenset(folded), exact = frozenset(exact))
