"""
©AngelaMos | 2026
detector.py

Format detection via per-format confidence scoring

Runs each input string through five scoring functions (one per supported format) that
check charset membership, structural constraints like padding alignment, and whether the
decoded result is printable text. Scores are clamped to [0.0, 1.0] and rounded to two
decimals, so that the number compared with the threshold is the one shown to the user.
Results that reach it are returned as DetectionResult instances, sorted by confidence
descending. Equal scores keep the order of _SCORERS, which lists the format with the
smaller alphabet first. A score of 0.0 rules a format out, whatever the threshold is.
Above 0.0 a format is reported together with what the text decodes to, so every scorer
has to decode the text as it was given and not its cleaned copy.

Fitting an alphabet proves little, because words, numbers, and names fit it too. A
scorer therefore looks for a signal that plain text lacks, such as padding in base64 and
base32, or a capital after a lowercase letter in base64 and base64url. Without that
signal the score stays below the threshold unless the decode is readable. base64url that
contains neither - nor _ needs both, because nothing else tells it apart from a word.

Key exports:
  DetectionResult - Frozen dataclass with format, confidence, and decoded bytes
  detect_encoding() - Returns all formats that reach the confidence threshold
  detect_best() - Returns the single highest-confidence result, or None
  score_all_formats() - Returns the confidence score of every format, low ones included

Connects to:
  constants.py - imports charsets, block sizes, thresholds, ScoreWeight, EncodingFormat
  encoders.py - imports try_decode
  utils.py - imports is_printable_text
  peeler.py - imports DetectionResult, detect_best, score_all_formats
  formatter.py - imports DetectionResult
  cli.py - imports detect_encoding, score_all_formats
  test_detector.py - tests detection accuracy per format
"""

import re
from collections.abc import Callable
from dataclasses import dataclass

from base64_tool.constants import (
    BASE32_BLOCK_SIZE,
    BASE32_CHARSET,
    BASE64_BLOCK_SIZE,
    BASE64_CHARSET,
    BASE64URL_CHARSET,
    CONFIDENCE_THRESHOLD,
    EncodingFormat,
    FULLY_PRINTABLE,
    HEX_CHARSET,
    HEX_SEPARATORS,
    MIN_DIGITS_ONLY_HEX_LENGTH,
    MIN_INPUT_LENGTH,
    ScoreWeight as W,
)
from base64_tool.encoders import try_decode
from base64_tool.utils import is_printable_text


@dataclass(frozen = True, slots = True)
class DetectionResult:
    """
    A format that a text may be in, with its score and the decoded data
    """
    format: EncodingFormat
    confidence: float
    decoded: bytes | None


_INNER_CAPITAL = re.compile(r"[a-z][0-9]*[A-Z]")


def _join_groups(groups: list[str]) -> str:
    """
    Joins groups of equal width, of which only the last may be shorter, and returns
    an empty string for any others
    """
    if not groups:
        return ""
    width = len(groups[0])
    is_even = all(len(group) == width for group in groups[:-1])
    return "".join(groups) if is_even and len(groups[-1]) <= width else ""


def _join_lines(data: str) -> str:
    """
    Joins the lines of a wrapped block, without the whitespace around them
    """
    return _join_groups([line.strip() for line in data.splitlines()])


def _is_plain_text(decoded: bytes) -> bool:
    """
    Checks whether decoded data has only ASCII letters, digits, and whitespace in it
    """
    return b"".join(decoded.split()).isalnum()


def _is_readable(encoded: str, decoded: bytes) -> bool:
    """
    Checks whether a text has letters in it and decodes to printable characters only
    """
    has_letters = any(c.isalpha() for c in encoded)
    return has_letters and is_printable_text(decoded, FULLY_PRINTABLE)


def _score_base64(data: str) -> float:
    """
    Rates how likely a text is base64, from 0.0 to 1.0
    """
    stripped = _join_lines(data)
    if len(stripped) < MIN_INPUT_LENGTH:
        return 0.0
    if not all(c in BASE64_CHARSET for c in stripped):
        return 0.0
    if len(stripped) % BASE64_BLOCK_SIZE != 0:
        return 0.0

    decoded = try_decode(data, EncodingFormat.BASE64)
    if decoded is None:
        return 0.0

    score = W.B64_BASE + W.B64_VALID_PADDING + W.DECODE_SUCCESS

    if any(c in stripped for c in "+/"):
        score += W.B64_SPECIAL_CHARS

    has_inner_capital = _INNER_CAPITAL.search(stripped) is not None
    if has_inner_capital:
        score += W.B64_MIXED_CASE

    has_signal = has_inner_capital or stripped.endswith("=")
    if not has_signal and not _is_readable(stripped, decoded):
        score -= W.NO_SIGNAL_PENALTY

    if len(stripped) >= 8:
        score += W.LONGER_INPUT

    if is_printable_text(decoded):
        score += W.PRINTABLE_RESULT

    return min(score, 1.0)


def _score_base64url(data: str) -> float:
    """
    Rates how likely a text is base64url, from 0.0 to 1.0
    """
    stripped = _join_lines(data)
    if len(stripped) < MIN_INPUT_LENGTH:
        return 0.0
    if not all(c in BASE64URL_CHARSET for c in stripped):
        return 0.0

    decoded = try_decode(data, EncodingFormat.BASE64URL)
    if decoded is None:
        return 0.0
    is_text = is_printable_text(decoded)

    has_inner_capital = _INNER_CAPITAL.search(stripped) is not None
    has_url_chars = any(c in stripped for c in "-_")
    if has_url_chars:
        is_plausible = has_inner_capital or _is_readable(stripped, decoded)
    else:
        is_unpadded = len(stripped) % BASE64_BLOCK_SIZE != 0
        is_plausible = has_inner_capital and is_unpadded and is_text
    if not is_plausible:
        return 0.0

    score = W.B64URL_BASE + W.DECODE_SUCCESS

    if has_url_chars:
        score += W.B64URL_SAFE_CHARS

    if has_inner_capital:
        score += W.B64URL_MIXED_CASE

    if is_text:
        score += W.PRINTABLE_RESULT

    return min(score, 1.0)


def _score_base32(data: str) -> float:
    """
    Rates how likely a text is base32, from 0.0 to 1.0
    """
    stripped = _join_groups(data.split()).upper()
    if len(stripped) < BASE32_BLOCK_SIZE:
        return 0.0
    if not all(c in BASE32_CHARSET for c in stripped):
        return 0.0

    decoded = try_decode(data, EncodingFormat.BASE32)
    if decoded is None:
        return 0.0
    is_text = is_printable_text(decoded)

    score = W.B32_BASE + W.DECODE_SUCCESS

    if len(stripped) % BASE32_BLOCK_SIZE == 0:
        score += W.B32_VALID_PADDING
    elif not is_text:
        return 0.0

    if data == data.upper():
        score += W.B32_UPPERCASE

    has_digits = any(c.isdigit() for c in stripped)
    is_hex = all(c in HEX_CHARSET for c in stripped)
    has_signal = stripped.endswith("=") or (has_digits and not is_hex)
    if not has_signal and not _is_plain_text(decoded):
        score -= W.NO_SIGNAL_PENALTY

    if is_text:
        score += W.PRINTABLE_RESULT

    return min(score, 1.0)


def _score_hex(data: str) -> float:
    """
    Rates how likely a text is hex, from 0.0 to 1.0
    """
    spaced = data
    for sep in HEX_SEPARATORS:
        spaced = spaced.replace(sep, " ")
    groups = spaced.split()
    hex_only = _join_groups(groups)

    if len(hex_only) < MIN_INPUT_LENGTH:
        return 0.0
    if not all(c in HEX_CHARSET for c in hex_only):
        return 0.0
    if len(groups[0]) % 2 != 0:
        return 0.0

    decoded = try_decode(data, EncodingFormat.HEX)
    if decoded is None:
        return 0.0

    score = W.HEX_BASE + W.HEX_DECODE_SUCCESS

    if len(groups) > 1:
        score += W.HEX_SEPARATOR_PRESENT

    is_long_enough = len(hex_only) >= MIN_DIGITS_ONLY_HEX_LENGTH
    if not hex_only.isdigit():
        score += W.HEX_ALPHA_CHARS
    elif not (is_long_enough and _is_plain_text(decoded)):
        score -= W.NO_SIGNAL_PENALTY

    is_consistent_case = (hex_only == hex_only.lower() or hex_only == hex_only.upper())
    if is_consistent_case:
        score += W.HEX_CONSISTENT_CASE

    if len(hex_only) >= 8:
        score += W.LONGER_INPUT

    if is_printable_text(decoded):
        score += W.PRINTABLE_RESULT

    return min(score, 1.0)


_URL_PATTERN = re.compile(r"%[0-9a-fA-F]{2}")


def _score_url(data: str) -> float:
    """
    Rates how likely a text is percent-encoded, from 0.0 to 1.0
    """
    if len(data) < MIN_INPUT_LENGTH:
        return 0.0

    matches = _URL_PATTERN.findall(data)
    if not matches:
        return 0.0

    decoded = try_decode(data, EncodingFormat.URL)
    if decoded is None:
        return 0.0

    encoded_char_count = len(matches) * 3
    ratio = encoded_char_count / len(data)
    score = W.URL_BASE + min(ratio * W.URL_RATIO_MULTIPLIER, W.URL_RATIO_CAP)

    decoded_text = decoded.decode("utf-8", errors = "replace")
    if decoded_text != data:
        score += W.URL_DECODE_CHANGED

    has_raw_whitespace = any(c.isspace() for c in data.strip())
    if is_printable_text(decoded) and not has_raw_whitespace:
        score += W.PRINTABLE_RESULT

    return min(score, 1.0)


_SCORERS: dict[EncodingFormat,
               Callable[[str],
                        float]] = {
                            EncodingFormat.HEX: _score_hex,
                            EncodingFormat.BASE32: _score_base32,
                            EncodingFormat.BASE64: _score_base64,
                            EncodingFormat.BASE64URL: _score_base64url,
                            EncodingFormat.URL: _score_url,
                        }


def score_all_formats(data: str) -> dict[EncodingFormat, float]:
    """
    Returns the score of every format for a text, rounded to two decimals
    """
    return {fmt: round(scorer(data), 2) for fmt, scorer in _SCORERS.items()}


def detect_encoding(
    data: str,
    *,
    threshold: float = CONFIDENCE_THRESHOLD,
) -> list[DetectionResult]:
    """
    Returns the formats whose score reaches the threshold, best first
    """
    results: list[DetectionResult] = []

    for fmt, confidence in score_all_formats(data).items():
        if confidence > 0 and confidence >= threshold:
            decoded = try_decode(data, fmt)
            results.append(
                DetectionResult(
                    format = fmt,
                    confidence = confidence,
                    decoded = decoded,
                )
            )

    results.sort(key = lambda r: r.confidence, reverse = True)
    return results


def detect_best(
    data: str,
    *,
    threshold: float = CONFIDENCE_THRESHOLD,
) -> DetectionResult | None:
    """
    Returns the format with the best score, or None if no score reaches the threshold
    """
    results = detect_encoding(data, threshold = threshold)
    return results[0] if results else None
