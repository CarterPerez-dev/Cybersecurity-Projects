"""
©AngelaMos | 2026
entropy.py

Shannon entropy, and a detector for data that looks random

Encrypted and compressed data uses all byte values about equally often,
and that is what the entropy measures. EntropyDetector slides a window
over the bytes and joins neighbors that reach the threshold into one
region. The window of 512 bytes belongs to the default threshold of 7.2:
512 random bytes measure about 7.6 bits per byte, 256 only about 7.2.

Key exports:
  shannon_entropy(), shannon_entropy_str() - bits per byte or character
  detect_high_entropy_regions() - start, end, and entropy of each region
  EntropyDetector - reports the regions as NET_HIGH_ENTROPY

Connects to:
  network_scanner.py - checks TCP streams of an unknown protocol
  exfiltration.py - measures DNS names
  base.py, constants.py - DetectorMatch and DEFAULT_ENTROPY_THRESHOLD
"""

import math
from collections import Counter

from dlp_scanner.constants import DEFAULT_ENTROPY_THRESHOLD
from dlp_scanner.detectors.base import DetectorMatch


WINDOW_SIZE: int = 512
WINDOW_STEP: int = 256


def shannon_entropy(data: bytes) -> float:
    """
    Calculate Shannon entropy in bits per byte
    """
    return _entropy(Counter(data))


def shannon_entropy_str(text: str) -> float:
    """
    Calculate Shannon entropy in bits per character
    """
    return _entropy(Counter(text))


def _entropy(counts: Counter[int] | Counter[str]) -> float:
    """
    Calculate the entropy of symbols that occur this often
    """
    total = counts.total()
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def detect_high_entropy_regions(
    data: bytes,
    threshold: float = DEFAULT_ENTROPY_THRESHOLD,
    window_size: int = WINDOW_SIZE,
    step: int = WINDOW_STEP,
) -> list[tuple[int,
                int,
                float]]:
    """
    Find regions of high entropy using a sliding window

    Returns list of (start_offset, end_offset, entropy_value)
    """
    if len(data) < window_size:
        h = shannon_entropy(data)
        if h >= threshold:
            return [(0, len(data), h)]
        return []

    regions: list[tuple[int, int, float]] = []
    i = 0

    while i + window_size <= len(data):
        window = data[i : i + window_size]
        h = shannon_entropy(window)

        if h >= threshold:
            end = i + window_size
            while end + step <= len(data):
                next_window = data[end - window_size + step : end + step]
                next_h = shannon_entropy(next_window)
                if next_h < threshold:
                    break
                h = max(h, next_h)
                end += step

            regions.append((i, end, h))
            i = end
        else:
            i += step

    return regions


class EntropyDetector:
    """
    Detects high-entropy data that may indicate encrypted
    or compressed content

    It needs the original bytes, since decoding them to text first replaces
    most of what makes them look random
    """
    def __init__(
        self,
        threshold: float = DEFAULT_ENTROPY_THRESHOLD,
    ) -> None:
        self._threshold = threshold

    def detect(self, data: bytes) -> list[DetectorMatch]:
        """
        Scan raw bytes for high-entropy regions
        """
        regions = detect_high_entropy_regions(
            data,
            threshold = self._threshold,
        )

        matches: list[DetectorMatch] = []
        for start, end, entropy_val in regions:
            score = min(
                1.0,
                (entropy_val - self._threshold) / (8.0 - self._threshold) * 0.5 + 0.5,
            )

            matches.append(
                DetectorMatch(
                    rule_id = "NET_HIGH_ENTROPY",
                    rule_name = "High Entropy Data",
                    start = start,
                    end = end,
                    matched_text = f"[{end - start} bytes, H={entropy_val:.2f}]",
                    score = score,
                    context_keywords = [],
                    compliance_frameworks = [],
                )
            )

        return matches
