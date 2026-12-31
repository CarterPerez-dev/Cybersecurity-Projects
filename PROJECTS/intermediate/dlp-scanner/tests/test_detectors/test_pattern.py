"""
©AngelaMos | 2026
test_pattern.py

Tests for PatternDetector, its allowlist, and the checksums

One spelling of a number on the allowlist has to cover all the others, so
555.234.5678 also stands for +1 (555) 234-5678. An empty allowlist becomes
KNOWN_TEST_VALUES, so a test that wants a match has to use another value.

Tests:
  Allowlist - spellings, and similar values that are still reported
  Checksums - cards, IBANs, NHS and DEA numbers, and NPIs
  PatternDetector - SSNs and emails in short texts

Connects to:
  pattern.py - PatternDetector
  registry.py, pii.py - ALL_RULES and PII_RULES
"""

import pytest

from dlp_scanner.detectors.pattern import PatternDetector
from dlp_scanner.detectors.registry import ALL_RULES
from dlp_scanner.detectors.rules.pii import PII_RULES


def _values(text: str, *allowlist: str) -> list[str]:
    """
    List what all rules match in a text, except for the allowlisted values
    """
    detector = PatternDetector(ALL_RULES, frozenset(allowlist))
    return [match.matched_text for match in detector.detect(text)]


class TestAllowlist:
    @pytest.mark.parametrize(
        "text",
        [
            "card 4111111111111111",
            "card 4111 1111 1111 1111",
            "card 4111-1111-1111-1111",
            "ssn 123-45-6789",
            "ssn 123 45 6789",
            "ssn 123456789",
        ],
    )
    def test_known_test_value_in_any_spelling(self, text: str) -> None:
        assert _values(text) == []

    @pytest.mark.parametrize(
        "spellings",
        [
            ["4532015112830366",
             "4532 0151 1283 0366",
             "4532-0151-1283-0366"],
            ["GB29NWBK60161331926819",
             "GB29 NWBK 6016 1331 9268 19"],
            ["W426545307610",
             "W426-545-30-761-0"],
            [
                "5552345678",
                "555-234-5678",
                "555.234.5678",
                "(555) 234-5678",
                "15552345678",
                "1-555-234-5678",
                "1.555.234.5678",
                "+15552345678",
                "+1 555 234 5678",
                "+1 (555) 234-5678",
            ],
            ["+442071838750"],
        ],
        ids = ["card",
               "iban",
               "license",
               "phone",
               "international phone"],
    )
    def test_each_spelling_stands_for_all_of_them(self, spellings: list[str]) -> None:
        for listed in spellings:
            for written in spellings:
                assert _values(f"x {written} x")
                assert _values(f"x {written} x", listed) == []

    @pytest.mark.parametrize(
        ("listed",
         "written"),
        [
            ("192.168.1.10",
             "192.168.11.0"),
            ("ann-lee@corp.org",
             "annlee@corp.org"),
            ("456-78-9012",
             "456-78-9013"),
            ("555.234.5678",
             "1.555.234.5679"),
        ],
    )
    def test_other_values_are_still_reported(self, listed: str, written: str) -> None:
        assert _values(f"x {listed} x", listed) == []
        assert _values(f"x {written} x", listed) == [written]


class TestChecksums:
    @pytest.mark.parametrize(
        ("rule_id",
         "number"),
        [
            ("FIN_CREDIT_CARD_VISA",
             "4532015112830366"),
            ("FIN_CREDIT_CARD_MC",
             "5425233430109903"),
            ("FIN_CREDIT_CARD_AMEX",
             "374245455400126"),
            ("FIN_CREDIT_CARD_DISC",
             "6011111111111117"),
            ("FIN_IBAN",
             "GB29NWBK60161331926819"),
            ("FIN_NHS_NUMBER",
             "9434765919"),
            ("HEALTH_DEA_NUMBER",
             "AB1234563"),
            ("HEALTH_NPI",
             "1234567893"),
        ],
    )
    def test_number_with_a_wrong_digit_is_not_matched(
        self,
        rule_id: str,
        number: str,
    ) -> None:
        def matching_rules(text: str) -> set[str]:
            return {match.rule_id for match in PatternDetector(ALL_RULES).detect(text)}

        wrong = f"{number[:-1]}{(int(number[-1]) + 1) % 10}"
        assert rule_id in matching_rules(f"x {number} x")
        assert rule_id not in matching_rules(f"x {wrong} x")


class TestPatternDetector:
    def test_detects_ssn_in_text(self) -> None:
        detector = PatternDetector(rules = PII_RULES, allowlist_values = frozenset())
        text = "Employee SSN is 234-56-7890 on file."
        matches = detector.detect(text)
        ssn_matches = [m for m in matches if m.rule_id == "PII_SSN"]
        assert len(ssn_matches) == 1
        assert ssn_matches[0].matched_text == "234-56-7890"

    def test_skips_allowlisted_values(self) -> None:
        detector = PatternDetector(rules = PII_RULES)
        text = "Test SSN: 123-45-6789"
        matches = detector.detect(text)
        ssn_matches = [m for m in matches if m.rule_id == "PII_SSN"]
        assert len(ssn_matches) == 0

    def test_detects_email(self) -> None:
        detector = PatternDetector(rules = PII_RULES, allowlist_values = frozenset())
        text = "Contact: alice@company.com for details."
        matches = detector.detect(text)
        email_matches = [m for m in matches if m.rule_id == "PII_EMAIL"]
        assert len(email_matches) == 1

    def test_no_matches_in_clean_text(self) -> None:
        detector = PatternDetector(rules = PII_RULES)
        text = "This is a perfectly clean document."
        matches = detector.detect(text)
        assert len(matches) == 0

    def test_multiple_matches_in_one_text(self) -> None:
        detector = PatternDetector(rules = PII_RULES, allowlist_values = frozenset())
        text = (
            "Name: John, SSN: 234-56-7890, "
            "Email: john@test.org, Phone: (555) 234-5678"
        )
        matches = detector.detect(text)
        rule_ids = {m.rule_id for m in matches}
        assert "PII_SSN" in rule_ids
        assert "PII_EMAIL" in rule_ids
