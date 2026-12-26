"""
©AngelaMos | 2026
test_utils.py

Tests for the text helpers in utils.py

The limits are written in terms of constants.py, so a function that stops
following its constant fails here as soon as the constant is changed.

Tests:
  TestPreviews - text up to PREVIEW_LENGTH is whole, longer text is cut, binary is hex,
                 one line or several, characters that are drawn as nothing
  TestIsPrintableText - shares above and below PRINTABLE_RATIO_THRESHOLD, line breaks,
                        data that is empty or not UTF-8

Connects to:
  utils.py - imports is_printable_text, safe_bytes_preview, safe_text_preview, truncate
  constants.py - imports PREVIEW_LENGTH, PRINTABLE_RATIO_THRESHOLD
"""

from collections.abc import Callable

import pytest

from base64_tool.constants import PREVIEW_LENGTH, PRINTABLE_RATIO_THRESHOLD
from base64_tool.utils import (
    is_printable_text,
    safe_bytes_preview,
    safe_text_preview,
    truncate,
)


class TestPreviews:
    @pytest.mark.parametrize("shorten", [truncate, safe_text_preview])
    def test_text(self, shorten: Callable[[str], str]) -> None:
        """
        Checks that text is cut after PREVIEW_LENGTH characters and marked as cut
        """
        longest = "a" * PREVIEW_LENGTH
        assert shorten(longest) == longest
        assert shorten(longest + "b") == longest + "..."

    def test_bytes(self) -> None:
        """
        Checks that UTF-8 is shown as text and anything else as hex, both cut the same way
        """
        assert safe_bytes_preview(b"caf\xc3\xa9") == "caf\u00e9"
        assert safe_bytes_preview(b"caf\xe9") == "636166e9"
        text = b"a" * (PREVIEW_LENGTH + 1)
        assert safe_bytes_preview(text) == "a" * PREVIEW_LENGTH + "..."
        binary = b"\xff" * PREVIEW_LENGTH
        assert safe_bytes_preview(binary) == "f" * PREVIEW_LENGTH + "..."

    def test_one_line_or_several(self) -> None:
        """
        Checks that line breaks and tabs are shown as codes unless several lines are allowed
        """
        text = "GET /\r\nHost:\ta\nid=1\r"
        assert safe_text_preview(text) == r"GET /\r\nHost:\ta\nid=1\r"
        assert safe_bytes_preview(text.encode("utf-8")) == r"GET /\r\nHost:\ta\nid=1\r"
        assert safe_text_preview(text, multiline = True) == "GET /\nHost:\ta\nid=1\\r"

    @pytest.mark.parametrize(
        "char",
        list(
            "\u034f\u115f\u1160\u17b4\u17b5\u180b\u180c\u180d\u180f\u3164\uffa0"
            "\ufe00\ufe0f\U000e0100\U000e01ef"
            "\u2800\U00013441\U00013442\U0001d159"
        ),
    )
    def test_characters_drawn_as_nothing(self, char: str) -> None:
        """
        Checks that a letter, mark, or symbol without any ink is replaced with its code
        """
        assert char.isprintable()
        code = char.encode("unicode_escape").decode("ascii")
        assert safe_text_preview(f"a{char}b") == f"a{code}b"

    def test_characters_of_any_script(self) -> None:
        """
        Checks that letters and symbols that can be seen are not replaced, whatever they are
        """
        text = "caf\u00e9 \u0416 \u4e16\u754c \u115e\u1161 \u2801 \ufdff\ufe10"
        assert safe_text_preview(text) == text


class TestIsPrintableText:
    def test_share_of_printable_characters(self) -> None:
        """
        Checks that text needs at least PRINTABLE_RATIO_THRESHOLD of printable characters
        """
        enough = round(100 * PRINTABLE_RATIO_THRESHOLD)
        assert is_printable_text(b"a" * enough + b"\x00" * (100 - enough))
        assert not is_printable_text(b"a" * (enough - 1) + b"\x00" * (101 - enough))

    def test_line_breaks_and_tabs(self) -> None:
        """
        Checks that whitespace control characters count as printable
        """
        assert is_printable_text(b"\r\n\t")

    @pytest.mark.parametrize("data", [b"", b"\xff\xfe"])
    def test_not_text(self, data: bytes) -> None:
        """
        Checks that empty data and data that is not UTF-8 are not text
        """
        assert not is_printable_text(data)
