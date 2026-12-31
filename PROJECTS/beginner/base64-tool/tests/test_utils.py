"""
©AngelaMos | 2026
test_utils.py

Tests for the text helpers in utils.py

The limits are written in terms of constants.py, so a function that stops
following its constant fails here as soon as the constant is changed.

Tests:
  TestLines - lines without empty ones and without the whitespace around them
  TestPreviews - text up to PREVIEW_LENGTH is whole, longer text is cut, binary is hex,
                 one line or several, characters that are drawn as nothing, the width of
                 every character of Unicode, text in many scripts
  TestIsPrintableText - shares at and below PRINTABLE_RATIO_THRESHOLD, line breaks,
                        data that is empty or not UTF-8

Connects to:
  utils.py - imports is_printable_text, nonempty_lines, safe_bytes_preview,
             safe_text_preview, truncate
  constants.py - imports PREVIEW_LENGTH, PRINTABLE_RATIO_THRESHOLD
  screen.py - imports widest_cells
"""

import sys
from collections.abc import Callable

import pytest
from rich.cells import cell_len

from base64_tool.constants import PREVIEW_LENGTH, PRINTABLE_RATIO_THRESHOLD
from base64_tool.utils import (
    is_printable_text,
    nonempty_lines,
    safe_bytes_preview,
    safe_text_preview,
    truncate,
)
from tests.screen import widest_cells


class TestLines:
    def test_empty_lines_and_indents(self) -> None:
        """
        Checks that only the text of each line is left, whatever ends the line
        """
        assert nonempty_lines("\n  a b\t\r\n\r\n \nc\n\n") == ["a b", "c"]
        assert nonempty_lines(" \n") == []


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

    @pytest.mark.parametrize(
        "char",
        list("\xa0\xad\u0378\u0600\u2028\u202e\u200b\u3000\ue000\U000e0041"),
    )
    def test_characters_that_are_not_printable(self, char: str) -> None:
        """
        Checks that other spaces, formatting, and characters without a meaning are replaced
        """
        assert safe_text_preview(f"a{char}b") == f"a{ascii(char)[1 :-1]}b"

    def test_no_character_is_wider_than_counted(self) -> None:
        """
        Checks that no terminal needs more cells for a preview than Rich leaves for it
        """
        too_wide = []
        for char in filter(str.isprintable, map(chr, range(sys.maxunicode + 1))):
            preview = safe_text_preview(char)
            if sum(map(widest_cells, preview)) > cell_len(preview):
                too_wide.append(ascii(char))
        assert too_wide == []

    @pytest.mark.parametrize(
        "text",
        [
            "caf\u00e9 na\u00efve stra\u00dfe",
            "\u041f\u0440\u0438\u0432\u0435\u0442",
            "\u03ba\u03cc\u03c3\u03bc\u03b5",
            "\u05e9\u05dc\u05d5\u05dd",
            "\u0645\u0631\u062d\u0628\u0627",
            "\u4e16\u754c \u3053\u3093\u306b\u3061\u306f \uc548\ub155",
            "\u20ac\u00a3\u00a9\u2122\u2192\u2713\u2500\u2801",
            "\U0001f600\U0001f680",
        ],
    )
    def test_characters_of_any_script(self, text: str) -> None:
        """
        Checks that letters and symbols that can be seen are not replaced, whatever they are
        """
        assert safe_text_preview(text) == text

    @pytest.mark.parametrize("mark", ["\u0301", "\u093e", "\u094d", "\u20dd", "\u302e"])
    def test_marks_are_shown_as_codes(self, mark: str) -> None:
        """
        Checks that a mark is replaced, because it takes a cell of its own on some terminals
        """
        code = mark.encode("unicode_escape").decode("ascii")
        assert safe_text_preview(f"cafe{mark}") == f"cafe{code}"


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
