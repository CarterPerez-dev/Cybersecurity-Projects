"""
©AngelaMos | 2026
test_entropy.py

Tests for measuring entropy, and for EntropyDetector

Random bytes have to be reported, and plain text must not be. Two tests of
EntropyDetector guard the window size, which belongs to the default
threshold. All of 300 random windows have to reach it, and a longer run has
to be one region. With a window of 256 bytes instead of 512, both fail.

Tests:
  shannon_entropy(), shannon_entropy_str() - equal and random bytes, and text
  detect_high_entropy_regions() - random data, text, and a short input
  EntropyDetector - base85, text, and random windows

Connects to:
  entropy.py - all of these, and WINDOW_SIZE
"""

import os
import random

from dlp_scanner.detectors.entropy import (
    WINDOW_SIZE,
    shannon_entropy,
    shannon_entropy_str,
    detect_high_entropy_regions,
    EntropyDetector,
)


class TestShannonEntropy:
    def test_all_same_bytes_is_zero(self) -> None:
        data = b"\x00" * 100
        assert shannon_entropy(data) == 0.0

    def test_empty_data_is_zero(self) -> None:
        assert shannon_entropy(b"") == 0.0

    def test_english_text_in_expected_range(self) -> None:
        text = b"the quick brown fox jumps over the lazy dog"
        h = shannon_entropy(text)
        assert 3.5 <= h <= 5.0

    def test_random_bytes_near_maximum(self) -> None:
        data = os.urandom(10000)
        h = shannon_entropy(data)
        assert h > 7.5

    def test_two_byte_values_is_one_bit(self) -> None:
        data = b"\x00\x01" * 50
        h = shannon_entropy(data)
        assert abs(h - 1.0) < 0.01

    def test_string_entropy_matches_bytes(self) -> None:
        text = "hello world"
        h_str = shannon_entropy_str(text)
        h_bytes = shannon_entropy(text.encode("utf-8"))
        assert abs(h_str - h_bytes) < 0.001

    def test_every_character_of_a_string_counts_once(self) -> None:
        undecodable = bytes(range(0x80, 0x100))
        text = undecodable.decode("utf-8", errors = "surrogateescape")
        assert shannon_entropy_str(text) == shannon_entropy(undecodable) == 7.0


class TestHighEntropyRegions:
    def test_random_data_detected(self) -> None:
        data = os.urandom(1024)
        regions = detect_high_entropy_regions(data, threshold = 7.0)
        assert len(regions) > 0

    def test_plaintext_not_detected(self) -> None:
        data = b"the quick brown fox " * 100
        regions = detect_high_entropy_regions(data, threshold = 7.0)
        assert len(regions) == 0

    def test_data_shorter_than_the_window_is_measured_as_a_whole(self) -> None:
        data = random.Random(4).randbytes(100)
        entropy = shannon_entropy(data)
        assert detect_high_entropy_regions(data, entropy) == [(0, 100, entropy)]
        assert detect_high_entropy_regions(data, entropy + 0.01) == []


class TestEntropyDetector:
    def test_detect_high_entropy_text(self) -> None:
        import base64

        detector = EntropyDetector(threshold = 5.5)
        matches = detector.detect(base64.b85encode(os.urandom(2048)))
        assert len(matches) > 0
        assert all(m.rule_id == "NET_HIGH_ENTROPY" for m in matches)

    def test_no_detection_in_normal_text(self) -> None:
        detector = EntropyDetector(threshold = 7.0)
        text = b"This is a normal text document with nothing suspicious."
        matches = detector.detect(text)
        assert len(matches) == 0

    def test_every_window_of_random_bytes_passes_the_default_threshold(self) -> None:
        rng = random.Random(1)
        for _ in range(300):
            blob = rng.randbytes(WINDOW_SIZE)
            assert len(EntropyDetector().detect(blob)) == 1

    def test_random_bytes_are_one_region(self) -> None:
        blob = random.Random(2).randbytes(20 * WINDOW_SIZE)
        matches = EntropyDetector().detect(blob)
        assert [(m.start, m.end) for m in matches] == [(0, len(blob))]
