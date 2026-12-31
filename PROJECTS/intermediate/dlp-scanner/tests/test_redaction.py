"""
©AngelaMos | 2026
test_redaction.py

Tests for the snippets of a report

Hypothesis puts SSNs, card numbers, email addresses, and tokens beside each
other in any order, and no snippet may show any of them unless the style is
none. The others compare one snippet in each style with what it should be.

Tests:
  Redactor - the styles partial, full, and none

Connects to:
  redaction.py - Redactor
  registry.py - DetectorRegistry finds the values to hide
  constants.py - RedactionStyle
"""

import pytest
from hypothesis import given
from hypothesis import strategies as st

from dlp_scanner.constants import RedactionStyle
from dlp_scanner.detectors.registry import DetectorRegistry
from dlp_scanner.redaction import Redactor


REGISTRY = DetectorRegistry()

values = st.sampled_from(
    [
        "456-78-9012",
        "234 56 7890",
        "4532015112830366",
        "4532 0151 1283 0366",
        "jane.doe@corp.org",
        "j@corp.org",
        "AKIAQWERTYUIOPASDFGH",
        "ghp_" + "a" * 36,
        "GB29NWBK60161331926819",
        "203.0.113.7",
        "555-234-5678",
    ]
)
separators = st.sampled_from(
    [" ",
     ",",
     ", ",
     "\n",
     "\t",
     " | ",
     ":",
     '","',
     " ssn: ",
     " and then "]
)
fields = st.lists(st.tuples(values, separators), min_size = 1, max_size = 8)


def _snippet(
    text: str,
    value: str,
    style: RedactionStyle = "partial",
    *others: str,
) -> str:
    """
    Redact one value in a text in which other values were matched too
    """
    spans = [(text.index(v), text.index(v) + len(v)) for v in (value, *others)]
    return Redactor(text, spans, style).snippet(*spans[0])


class TestNoRawValueIsShown:
    @given(fields = fields)
    @pytest.mark.parametrize("style", ["partial", "full"])
    def test_for_any_arrangement_of_values(
        self,
        style: RedactionStyle,
        fields: list[tuple[str,
                           str]],
    ) -> None:
        text = "".join(value + separator for value, separator in fields)
        matches = REGISTRY.detect(text)
        redactor = Redactor(text, [(m.start, m.end) for m in matches], style)
        for match in matches:
            snippet = redactor.snippet(match.start, match.end)
            assert [m.matched_text for m in matches if m.matched_text in snippet] == []

    def test_neighboring_match_that_looks_like_a_word(self) -> None:
        text = "code: blue ssn: 456-78-9012"
        assert "blue" in _snippet(text, "456-78-9012")
        assert "blue" not in _snippet(text, "456-78-9012", "partial", "blue")


class TestPartialStyle:
    @pytest.mark.parametrize(
        ("value",
         "shown"),
        [
            ("456-78-9012",
             "*******9012"),
            ("4532015112830366",
             "************0366"),
            ("jane@corp.org",
             "j***@corp.org"),
            ("j@corp.org",
             "*@corp.org"),
            ("Zk3v9QmT7xLr2Wd8Bn5YcH1p",
             "******************5YcH1p"),
            ("AB123456",
             "********"),
        ],
    )
    def test_masked_forms(self, value: str, shown: str) -> None:
        assert _snippet(value, value) == shown

    def test_labels_and_short_words_stay_readable(self) -> None:
        text = "name: Jane Doe | ssn: 456-78-9012 | city: Berlin"
        snippet = _snippet(text, "456-78-9012")
        assert snippet == "...me: Jane Doe | ssn: *******9012 | city: Berlin"

    def test_words_that_could_be_values_are_masked(self) -> None:
        text = "ref A7 ssn 456-78-9012 key abcdefghijklmnopqr"
        snippet = _snippet(text, "456-78-9012")
        assert snippet == "ref ** ssn *******9012 key ***************..."

    def test_line_breaks_become_spaces(self) -> None:
        text = "first line\nssn 456-78-9012\nlast line"
        snippet = _snippet(text, "456-78-9012")
        assert snippet == "first line ssn *******9012 last line"


class TestOtherStyles:
    def test_full_shows_nothing_from_the_text(self) -> None:
        text = "name: Jane Doe | ssn: 456-78-9012 | city: Berlin"
        assert _snippet(text, "456-78-9012", "full") == "[REDACTED]"

    def test_none_shows_the_text_as_it_is(self) -> None:
        text = "ref A7 ssn 456-78-9012 end"
        assert _snippet(text, "456-78-9012", "none") == text
