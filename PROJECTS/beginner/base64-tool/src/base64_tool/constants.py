"""
©AngelaMos | 2026
constants.py

Encoding format definitions, scoring weights, and shared constants

Defines the EncodingFormat enum, the ExitCode class, numeric thresholds used by the
detector (confidence, printable ratio, min input length), character set frozensets for
charset membership tests, and the ScoreWeight class that holds every per-format
confidence score contribution. All values shared across the package live here.

Some values are not free to tune. MAX_IDENTIFIER_LENGTH is the length of a SHA-512
digest in hex, the longest value that peel() returns as text instead of decoding it.
MIN_DIGEST_SIZE is the size of an MD5 digest in bytes. HEX_WRAP_WIDTHS lacks 64, the
length of a SHA-256 digest. Of random values that fill a wrapped line, at most 1 in
6,000 exceeds MAX_RANDOM_COINCIDENCE. NO_SIGNAL_PENALTY has to outweigh every bonus that
a string without any sign of its encoding can collect. Python calls INVISIBLE_CHARS and
UNEVEN_CHARS printable. Nothing is drawn for the first, and some terminals draw the
second wider than Rich counts them.

Key exports:
  EncodingFormat - StrEnum of supported formats (base64, base64url, base32, hex, url)
  ExitCode - CLI exit codes for success, error, and invalid input
  ScoreWeight - Per-format scoring weights used by detector.py
  BASE64_CHARSET, BASE64URL_CHARSET, BASE32_CHARSET, HEX_CHARSET - Valid character sets
  BASE64_BLOCK_SIZE, BASE32_BLOCK_SIZE - Characters in one padded block
  WRAP_WIDTHS, HEX_WRAP_WIDTHS - Characters per line when common tools wrap a text
  INVISIBLE_CHARS, UNEVEN_CHARS - Characters that could deceive the reader of a preview
  CONFIDENCE_THRESHOLD, PEEL_MAX_DEPTH, PREVIEW_LENGTH - Shared thresholds

Connects to:
  encoders.py - imports EncodingFormat, block sizes, HEX_SEPARATORS
  detector.py - imports EncodingFormat, ScoreWeight, charsets, block sizes, thresholds
  peeler.py - imports EncodingFormat, wrap widths, thresholds
  formatter.py - imports EncodingFormat, CUT_MARK, terminal and cell widths, thresholds
  utils.py - imports CUT_MARK, unsafe characters, cell widths, thresholds
  cli.py - imports EncodingFormat, ExitCode, PEEL_MAX_DEPTH, PEEL_MIN_DEPTH
"""

from enum import StrEnum
from typing import Final


class EncodingFormat(StrEnum):
    """
    The formats that b64tool can encode, decode, and detect
    """
    BASE64 = "base64"
    BASE64URL = "base64url"
    BASE32 = "base32"
    HEX = "hex"
    URL = "url"


class ExitCode:
    """
    What the exit codes of b64tool mean
    """
    SUCCESS: Final[int] = 0
    ERROR: Final[int] = 1
    INVALID_INPUT: Final[int] = 2


PEEL_MAX_DEPTH: Final[int] = 20

PEEL_MIN_DEPTH: Final[int] = 1

MAX_IDENTIFIER_LENGTH: Final[int] = 128

WRAP_WIDTHS: Final[frozenset[int]] = frozenset({60, 64, 70, 72, 76, 80})

HEX_WRAP_WIDTHS: Final[frozenset[int]] = frozenset({60, 76})

MIN_DIGEST_SIZE: Final[int] = 16

MAX_RANDOM_COINCIDENCE: Final[float] = 0.02

MIN_INPUT_LENGTH: Final[int] = 4

MIN_CONVINCING_LENGTH: Final[int] = 7

MIN_DIGITS_ONLY_HEX_LENGTH: Final[int] = 12

NAME_WORD_LENGTH: Final[int] = 3

RANDOM_CASE_MIN_WORDS: Final[int] = 4

PREVIEW_LENGTH: Final[int] = 72

OUTPUT_PREVIEW_LENGTH: Final[int] = 4096

CONFIDENCE_THRESHOLD: Final[float] = 0.6

PRINTABLE_RATIO_THRESHOLD: Final[float] = 0.8

FULLY_PRINTABLE: Final[float] = 1.0

BASE64_BLOCK_SIZE: Final[int] = 4

BASE32_BLOCK_SIZE: Final[int] = 8


class ScoreWeight:
    """
    How much each sign of a format adds to its confidence score, or takes away
    """
    DECODE_SUCCESS: Final[float] = 0.15
    PRINTABLE_RESULT: Final[float] = 0.15
    LONGER_INPUT: Final[float] = 0.05
    NO_SIGNAL_PENALTY: Final[float] = 0.4

    B64_BASE: Final[float] = 0.4
    B64_VALID_PADDING: Final[float] = 0.1
    B64_SPECIAL_CHARS: Final[float] = 0.1
    B64_MIXED_CASE: Final[float] = 0.1

    B64URL_BASE: Final[float] = 0.3
    B64URL_SAFE_CHARS: Final[float] = 0.25
    B64URL_MIXED_CASE: Final[float] = 0.1

    B32_BASE: Final[float] = 0.35
    B32_VALID_PADDING: Final[float] = 0.1
    B32_UPPERCASE: Final[float] = 0.1

    HEX_BASE: Final[float] = 0.3
    HEX_SEPARATOR_PRESENT: Final[float] = 0.2
    HEX_ALPHA_CHARS: Final[float] = 0.1
    HEX_CONSISTENT_CASE: Final[float] = 0.1
    HEX_DECODE_SUCCESS: Final[float] = 0.1

    URL_BASE: Final[float] = 0.3
    URL_RATIO_MULTIPLIER: Final[float] = 0.4
    URL_RATIO_CAP: Final[float] = 0.35
    URL_DECODE_CHANGED: Final[float] = 0.15


BASE64_CHARSET: Final[
    frozenset[str]
] = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")

BASE64URL_CHARSET: Final[
    frozenset[str]
] = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=")

BASE32_CHARSET: Final[frozenset[str]] = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567=")

HEX_CHARSET: Final[frozenset[str]] = frozenset("0123456789abcdefABCDEF")

HEX_SEPARATORS: Final[frozenset[str]] = frozenset(" :.-")

CUT_MARK: Final[str] = "..."

DEFAULT_TERMINAL_WIDTH: Final[int] = 80

MAX_CHAR_CELLS: Final[int] = 2

EAST_ASIAN_WIDE: Final[frozenset[str]] = frozenset({"W", "F"})

INVISIBLE_CHARS: Final[frozenset[str]] = frozenset(
    "\u115f\u180f\u2800"
    "\U00013441\U00013442\U0001d159"
)

UNEVEN_CHARS: Final[frozenset[str]] = frozenset(
    "\u17a4\u17d8\u261d\u26f9\u270c\u270d\u2e3a\u2e3b\U0001f3cb\U0001f3cc"
    "\U0001f574\U0001f575\U0001f590\U0001f93b\U0001f946"
).union(
    map(chr,
        range(0x3248,
              0x3250)),
    map(chr,
        range(0x1F1E6,
              0x1F200)),
)
