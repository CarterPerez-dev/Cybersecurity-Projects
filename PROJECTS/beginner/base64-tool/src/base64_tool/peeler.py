"""
©AngelaMos | 2026
peeler.py

Recursive multi-layer encoding detection and decoding

Iteratively calls detect_best() on the current text, decodes one layer at a time, and
continues until no encoding is detected, the decoded output is not valid UTF-8, or
max_depth is reached. Each iteration produces a PeelLayer record capturing the format,
confidence, and one-line previews. The complete result is returned as an immutable
PeelResult.

Once a layer is off, the text underneath may already be the answer. Keys, digests, and
many words are valid base64, base32, or hex, and decoding them destroys them. So peel()
stops when the next decode is not readable text, unless the current text is surely
encoded: it holds percent sequences or is longer than MAX_IDENTIFIER_LENGTH. Padding is
no such sign, because most keys in base64 end in it. The lines of a wrapped block count
as one string, but a column of values does not. It is a block if only the last line is
shorter, or if one of several lengths is too short for a digest, as in a hex dump. Full
lines are one if tools wrap text at their width, and if the last is padded or any of them
repeats its bytes too often to be a key, apart from a run at either end. Whenever peel()
stops at text that has a format, PeelResult.unpeeled names the format.

Key exports:
  PeelLayer - Frozen dataclass for a single decoded layer (depth, format, confidence, previews)
  PeelResult - Frozen dataclass with all layers, final bytes output, success flag, and
               the format that was left unpeeled
  peel() - Main entry point for recursive decoding

Connects to:
  constants.py - imports thresholds, wrap widths, EncodingFormat
  detector.py - imports DetectionResult, detect_best, score_all_formats
  utils.py - imports is_printable_text, nonempty_lines, and the previews
  formatter.py - imports PeelResult
  cli.py - imports peel
  test_peeler.py - tests single and multi-layer peeling
"""

from collections import Counter
from dataclasses import dataclass
from itertools import pairwise

from base64_tool.constants import (
    CONFIDENCE_THRESHOLD,
    HEX_WRAP_WIDTHS,
    MAX_IDENTIFIER_LENGTH,
    MAX_RANDOM_COINCIDENCE,
    MIN_DIGEST_SIZE,
    PEEL_MAX_DEPTH,
    WRAP_WIDTHS,
    EncodingFormat,
)
from base64_tool.detector import (
    DetectionResult,
    detect_best,
    score_all_formats,
)
from base64_tool.utils import (
    is_printable_text,
    nonempty_lines,
    safe_bytes_preview,
    safe_text_preview,
)


@dataclass(frozen = True, slots = True)
class PeelLayer:
    """
    One layer that came off, with previews of the text before and after
    """
    depth: int
    format: EncodingFormat
    confidence: float
    encoded_preview: str
    decoded_preview: str
    all_scores: tuple[tuple[EncodingFormat, float], ...] = ()


@dataclass(frozen = True, slots = True)
class PeelResult:
    """
    The layers that came off a text, and the data that was under them
    """
    layers: tuple[PeelLayer, ...]
    final_output: bytes
    success: bool
    unpeeled: DetectionResult | None = None


def _may_be_key(value: bytes) -> bool:
    """
    Checks whether bytes repeat as rarely as in a key, apart from a run at either end
    """
    middle = value.strip(value[: 1] + value[-1 :])
    equal_pairs = sum(count * (count - 1) for count in Counter(middle).values())
    return equal_pairs <= len(value) * (len(value) - 1) * MAX_RANDOM_COINCIDENCE


def _is_column(lines: list[str], fmt: EncodingFormat, decoded: bytes) -> bool:
    """
    Checks whether lines are a list of values and not one wrapped text
    """
    width = len(lines[0])
    last_width = len(lines[-1])
    if any(len(line) != width for line in lines[:-1]) or last_width > width:
        widths = [len(line) for line in lines]
        return len(decoded) * min(widths) >= MIN_DIGEST_SIZE * sum(widths)
    if len(lines) == 1 or last_width < width:
        return False
    if width not in (HEX_WRAP_WIDTHS if fmt == EncodingFormat.HEX else WRAP_WIDTHS):
        return True
    if lines[-1].endswith("="):
        return False
    ends = [len(decoded) * count // len(lines) for count in range(len(lines) + 1)]
    return all(_may_be_key(decoded[start : end]) for start, end in pairwise(ends))


def _is_surely_encoded(text: str, fmt: EncodingFormat, decoded: bytes) -> bool:
    """
    Checks whether text in a format cannot be a key, a digest, or a column of them
    """
    if fmt == EncodingFormat.URL:
        return True
    lines = ["".join(line.split()) for line in nonempty_lines(text)]
    value = decoded.hex() if fmt == EncodingFormat.HEX else "".join(lines)
    is_long = len(value) > MAX_IDENTIFIER_LENGTH
    return is_long and not _is_column(lines, fmt, decoded)


def peel(
    data: str,
    *,
    max_depth: int = PEEL_MAX_DEPTH,
    threshold: float = CONFIDENCE_THRESHOLD,
    verbose: bool = False,
) -> PeelResult:
    """
    Takes one encoding layer after the other off a text and returns what was under them
    """
    layers: list[PeelLayer] = []
    current_text = data
    current_bytes = data.encode("utf-8")
    unpeeled: DetectionResult | None = None

    while detection := detect_best(current_text, threshold = threshold):
        decoded_bytes = detection.decoded
        if decoded_bytes is None:
            break

        is_certain = (
            is_printable_text(decoded_bytes)
            or _is_surely_encoded(current_text,
                                  detection.format,
                                  decoded_bytes)
        )
        if len(layers) >= max_depth or (layers and not is_certain):
            unpeeled = detection
            break

        scores = (tuple(score_all_formats(current_text).items()) if verbose else ())

        layer = PeelLayer(
            depth = len(layers) + 1,
            format = detection.format,
            confidence = detection.confidence,
            encoded_preview = safe_text_preview(current_text),
            decoded_preview = safe_bytes_preview(decoded_bytes),
            all_scores = scores,
        )
        layers.append(layer)
        current_bytes = decoded_bytes

        try:
            current_text = decoded_bytes.decode("utf-8")
        except (UnicodeDecodeError, ValueError):
            break

    return PeelResult(
        layers = tuple(layers),
        final_output = current_bytes,
        success = len(layers) > 0,
        unpeeled = unpeeled,
    )
