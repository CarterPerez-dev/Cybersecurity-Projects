"""
©AngelaMos | 2026
test_context_distance.py

Tests for how close a keyword has to be, and for what counts as one

Hypothesis varies the words between a keyword and a value, and a closer
keyword may never add less. Compact JSON, form data, and XML have no spaces
between their fields, and one label in them must not count for every number.
Letters inside another word, like "sin" in "Business", add nothing.

Tests:
  apply_context_boost() - distances, the window, and spellings of a label
  DetectorRegistry - labels and ordinary words in whole texts

Connects to:
  context.py, registry.py - apply_context_boost() and DetectorRegistry
  base.py, constants.py - DetectorMatch, and the limits to compare with
"""

import pytest
from hypothesis import given
from hypothesis import strategies as st

from dlp_scanner.constants import (
    CONTEXT_BOOST_MAX,
    CONTEXT_BOOST_MIN,
    DEFAULT_CONTEXT_WINDOW_TOKENS,
    DEFAULT_MIN_CONFIDENCE,
)
from dlp_scanner.detectors.base import DetectorMatch
from dlp_scanner.detectors.context import apply_context_boost
from dlp_scanner.detectors.registry import DetectorRegistry


BASE_SCORE = 0.45
VALUE = "456-78-9012"
ORDER_IDS = range(234567890, 234567990)

word_lists = st.lists(st.text(alphabet = "bgkpvz/=-", min_size = 1, max_size = 80))
gaps = st.integers(min_value = 0, max_value = DEFAULT_CONTEXT_WINDOW_TOKENS - 1)


def _boost(before: str, after: str = "", keyword: str = "ssn") -> float:
    """
    Boost given to a value with the given text on either side
    """
    text = f"{before}{VALUE}{after}"
    match = DetectorMatch(
        rule_id = "PII_SSN",
        rule_name = "Test Rule",
        start = len(before),
        end = len(before) + len(VALUE),
        matched_text = VALUE,
        score = BASE_SCORE,
        context_keywords = [keyword],
    )
    return apply_context_boost(text, [match])[0].score - BASE_SCORE


def _best(text: str, rule_id: str) -> float:
    """
    Best score of one rule in a text
    """
    return max(m.score for m in DetectorRegistry().detect(text) if m.rule_id == rule_id)


class TestKeywordDistance:
    @given(gap = gaps, trailing = word_lists)
    def test_text_after_the_value_does_not_change_its_boost(
        self,
        gap: int,
        trailing: list[str],
    ) -> None:
        label = "ssn " + "zz " * gap
        assert _boost(label, " " + " ".join(trailing)) == _boost(label)

    @given(near = gaps, far = gaps)
    def test_closer_keywords_never_score_lower(self, near: int, far: int) -> None:
        near, far = sorted((near, far))
        assert _boost("ssn " + "zz " * near) >= _boost("ssn " + "zz " * far)

    @given(gap = gaps)
    def test_boost_stays_in_its_documented_range(self, gap: int) -> None:
        boost = _boost("ssn " + "zz " * gap)
        assert CONTEXT_BOOST_MIN <= round(boost, 9) <= CONTEXT_BOOST_MAX

    def test_label_in_the_same_word_gets_the_full_boost(self) -> None:
        assert _boost("ssn=") == pytest.approx(CONTEXT_BOOST_MAX)

    def test_keyword_at_the_edge_of_the_window_gets_the_smallest_boost(self) -> None:
        between = DEFAULT_CONTEXT_WINDOW_TOKENS - 1
        assert _boost("ssn " + "zz " * between) == pytest.approx(CONTEXT_BOOST_MIN)

    def test_keyword_beyond_the_window_gives_nothing(self) -> None:
        assert _boost("ssn " + "zz " * DEFAULT_CONTEXT_WINDOW_TOKENS) == 0

    def test_keyword_after_the_value_counts_too(self) -> None:
        assert _boost("", " is the ssn") == pytest.approx(_boost("ssn of the "))

    def test_nearest_of_several_keywords_decides(self) -> None:
        far_and_near = "ssn " + "zz " * 6 + "ssn "
        assert _boost(far_and_near) == pytest.approx(_boost("ssn "))


class TestKeywordSpelling:
    @pytest.mark.parametrize(
        "label",
        [
            "employee_ssn",
            "employeeSsn",
            "employeeSSN",
            "ssn_number",
            "SSNumber SSN",
            "ssnValue",
            "SSNValue",
            "ssn2",
            "SSNs",
            "emp-ssn",
        ],
    )
    def test_labels_containing_the_keyword_as_a_word_count(self, label: str) -> None:
        assert _boost(f"{label}: ") > 0

    @pytest.mark.parametrize("label", ["classname", "businessname", "passnumber"])
    def test_letters_of_the_keyword_inside_another_word_do_not_count(
        self,
        label: str,
    ) -> None:
        assert _boost(f"{label}: ") == 0

    @pytest.mark.parametrize(
        "label",
        [
            "social security",
            "social_security",
            "social-security",
            "socialSecurity",
            "SOCIALSECURITY",
            "Social  Security",
        ],
    )
    def test_two_word_keyword_matches_every_way_of_joining_it(self, label: str) -> None:
        assert _boost(f"{label}: ", keyword = "social security") > 0


class TestKeywordsInScannedText:
    def test_label_beside_a_passport_counts_whatever_follows(self) -> None:
        trailing = (
            " request_id=7b1c9e0e-6f0a-4a55-9d7e-3f1f1c2b8a11"
            " trace_id=4bf92f3577b34da6a3ce929d0e0e4736"
            " path=/api/v2/customers/identity/verification status=success"
        )
        alone = _best("passport: AB123456", "PII_PASSPORT_US")
        assert alone >= 0.40
        assert _best("passport: AB123456" + trailing, "PII_PASSPORT_US") == alone

    @pytest.mark.parametrize(
        "text",
        [
            '{"ssn":"on file","orders":[' +
            ",".join(f'{{"id":{i}}}' for i in ORDER_IDS) + "]}",
            "ssn=onfile&" + "&".join(f"id={i}" for i in ORDER_IDS),
            "<ssn>on file</ssn>" + "".join(f"<id>{i}</id>" for i in ORDER_IDS),
        ],
        ids = ["json",
               "form",
               "xml"],
    )
    def test_keyword_in_text_without_spaces_labels_only_what_is_near(
        self,
        text: str,
    ) -> None:
        reported = [
            match for match in DetectorRegistry().detect(text)
            if match.rule_id == "PII_SSN" and match.score >= DEFAULT_MIN_CONFIDENCE
        ]
        assert len(reported) <= DEFAULT_CONTEXT_WINDOW_TOKENS

    @pytest.mark.parametrize(
        "text",
        [
            '{"id":7,"name":"Ana","ssn":"456789012"}',
            "id=7&name=Ana&ssn=456789012",
            "<p><id>7</id><ssn>456789012</ssn></p>",
        ],
        ids = ["json",
               "form",
               "xml"],
    )
    def test_label_in_text_without_spaces_counts(self, text: str) -> None:
        assert _best(text, "PII_SSN") >= 0.65

    @pytest.mark.parametrize(
        ("word",
         "value",
         "rule_id"),
        [
            ("Business",
             "456-78-9012",
             "PII_SSN"),
            ("Processing",
             "456-78-9012",
             "PII_SSN"),
            ("hotel",
             "555-234-5678",
             "PII_PHONE"),
            ("company",
             "4532015112830366",
             "FIN_CREDIT_CARD_VISA"),
            ("lawsuit",
             "AKIAQWERTYUIOPASDFGH",
             "CRED_AWS_ACCESS_KEY"),
        ],
    )
    def test_ordinary_words_do_not_raise_a_score(
        self,
        word: str,
        value: str,
        rule_id: str,
    ) -> None:
        assert _best(f"{word} {value} x", rule_id) == _best(f"zzzz {value} x", rule_id)

    @pytest.mark.parametrize(
        "address",
        ["john@gmail.com",
         "john@mail.corp.org",
         "contact@corp.org"],
    )
    def test_an_email_is_not_its_own_context(self, address: str) -> None:
        assert _best(address, "PII_EMAIL") == _best("john@corp.org", "PII_EMAIL")

    @pytest.mark.parametrize(
        ("label",
         "value",
         "rule_id"),
        [
            ("cellphone",
             "555-234-5678",
             "PII_PHONE"),
            ("phonenumber",
             "555-234-5678",
             "PII_PHONE"),
            ("emailaddress",
             "john@corp.org",
             "PII_EMAIL"),
        ],
    )
    def test_joined_column_names_count(
        self,
        label: str,
        value: str,
        rule_id: str,
    ) -> None:
        assert _best(f"{label}: {value}", rule_id) > _best(f"zzzz: {value}", rule_id)
