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
stops when the next decode is not readable text, unless the current text is marked as
encoded: it holds percent sequences, ends in padding, or is longer than
MAX_IDENTIFIER_LENGTH. The lines of a wrapped block count as one string, but a column of
values of equal length does not.

Whenever peel() stops at text that has a format, because of that rule or
because of max_depth, it returns the format as PeelResult.unpeeled.

Key exports:
  PeelLayer - Frozen dataclass for a single decoded layer (depth, format, confidence, previews)
  PeelResult - Frozen dataclass with all layers, final bytes output, success flag, and
               the format that was left unpeeled
  peel() - Main entry point for recursive decoding

Connects to:
  constants.py - imports PEEL_MAX_DEPTH, MAX_IDENTIFIER_LENGTH, CONFIDENCE_THRESHOLD,
                 EncodingFormat
  detector.py - imports DetectionResult, detect_best, score_all_formats
  utils.py - imports is_printable_text, safe_bytes_preview, safe_text_preview
  formatter.py - imports PeelResult
  cli.py - imports peel
  test_peeler.py - tests single and multi-layer peeling
"""

from dataclasses import dataclass

from base64_tool.constants import (
    CONFIDENCE_THRESHOLD,
    MAX_IDENTIFIER_LENGTH,
    PEEL_MAX_DEPTH,
    EncodingFormat,
)
from base64_tool.detector import (
    DetectionResult,
    detect_best,
    score_all_formats,
)
from base64_tool.utils import (
    is_printable_text,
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


def _is_marked(text: str, fmt: EncodingFormat) -> bool:
    """
    Checks whether text looks like encoded data rather than a key or a digest
    """
    if fmt == EncodingFormat.URL or text.rstrip().endswith("="):
        return True
    lines = text.splitlines()
    is_column = len(lines) > 1 and len(lines[-1]) == len(lines[0])
    return not is_column and sum(map(len, lines)) > MAX_IDENTIFIER_LENGTH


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

        is_text = is_printable_text(decoded_bytes)
        is_ambiguous = not is_text and not _is_marked(current_text, detection.format)
        if len(layers) >= max_depth or (layers and is_ambiguous):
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
