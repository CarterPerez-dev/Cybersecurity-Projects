"""
©AngelaMos | 2026
test_views.py

Tests for readings() at the size limit

A text over the limit is only read as it is written, and a reading that outgrows
the limit is left out. Either way complete has to be False, or a search over the
readings would look like a full one. The views themselves are tested through the
layers that use them, in test_ingress.py and test_egress.py.

Connects to:
  views.py - readings(), the function under test
  config.py - MAX_NORMALIZE_BYTES, the limit
"""

from not_sandboxed import config
from not_sandboxed.normalize.views import readings


def test_a_text_too_large_to_decode_is_read_once_and_called_incomplete() -> None:
    text = "o-r-d-e-r " * (config.MAX_NORMALIZE_BYTES // 10 + 1)

    texts, complete = readings(text, config.MAX_VARIANTS)

    assert texts == {text}
    assert not complete


def test_a_reading_that_outgrows_the_cap_is_left_out_and_called_incomplete() -> None:
    one_character_that_normalizes_to_eighteen = "\ufdfa"
    text = one_character_that_normalizes_to_eighteen * (config.MAX_NORMALIZE_BYTES // 9)

    texts, complete = readings(text, config.MAX_VARIANTS)

    assert text in texts
    assert max(map(len, texts)) <= config.MAX_NORMALIZE_BYTES
    assert not complete


def test_a_text_within_the_cap_is_read_in_full() -> None:
    texts, complete = readings("o-r-d-e-r late", config.MAX_VARIANTS)

    assert "orderlate" in texts
    assert complete
