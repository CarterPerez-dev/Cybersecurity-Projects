"""
©AngelaMos | 2026
test_registry.py

Tests for the scores that the rules give to whole texts

Most of them look at what reaches the default min_confidence. An order
number or a timestamp must not pass for an SSN, a phone number, or an NPI
unless a label says so. TestDetectionCost measures time. It may only grow in
step with the text, even for one that is made to slow a regex down.

Tests:
  DetectorRegistry - labels, spellings, and other data nearby
  ALL_RULES - the time of every pattern on repeated input

Connects to:
  registry.py, constants.py - both of these, and DEFAULT_MIN_CONFIDENCE
  timing.py - growth()
"""

import random

import pytest

from dlp_scanner.constants import DEFAULT_MIN_CONFIDENCE
from dlp_scanner.detectors.registry import ALL_RULES, DetectorRegistry
from tests.timing import LINEAR_LIMIT, SIZE_FACTOR, growth


NUMBER_RULES = {"PII_SSN", "HEALTH_NPI", "FIN_NHS_NUMBER"}


def _scores(text: str) -> dict[str, float]:
    """
    Map each rule that reports something in a text to its best score
    """
    best: dict[str, float] = {}
    for match in DetectorRegistry().detect(text):
        if match.score >= DEFAULT_MIN_CONFIDENCE:
            best[match.rule_id] = max(match.score, best.get(match.rule_id, 0.0))
    return best


class TestSsnScoring:
    def test_bare_digits_without_a_label_are_not_reported(self) -> None:
        assert "PII_SSN" not in _scores("Order 234567890 shipped")

    def test_labeled_bare_digits_are_high(self) -> None:
        assert 0.65 <= _scores("SSN: 234567890")["PII_SSN"] < 0.85

    def test_dashed_number_without_a_label_is_medium(self) -> None:
        score = _scores("Order 456-78-9012 shipped")["PII_SSN"]
        assert score == pytest.approx(0.45)

    @pytest.mark.parametrize("text", ["ssn 456-78-9012", "SSN: 456 78 9012"])
    def test_labeled_formatted_number_is_critical(self, text: str) -> None:
        assert _scores(text)["PII_SSN"] >= 0.85

    @pytest.mark.parametrize(
        "text",
        [
            "ssn office, New York NY 10001-1234",
            "ssn 234-567890",
            "ssn 234-56 7890",
        ],
    )
    def test_other_groupings_are_not_an_ssn(self, text: str) -> None:
        assert "PII_SSN" not in _scores(text)

    def test_order_numbers_beside_emails_are_not_reported(self) -> None:
        rows = [f"{234567890 + i * 37} | buyer{i}@corp.org | 12.50" for i in range(50)]
        assert set(_scores("\n".join(rows))) == {"PII_EMAIL"}


class TestPhoneScoring:
    @pytest.mark.parametrize(
        "text",
        [
            "555-234-5678",
            "(555) 234-5678",
            "555234-5678",
            "1 555 234 5678",
            "+1 5552345678",
            "+15552345678",
        ],
    )
    def test_written_like_a_phone_number(self, text: str) -> None:
        assert _scores(f"reach me at {text} today")["PII_PHONE"] >= 0.25

    @pytest.mark.parametrize(
        "text",
        [
            "INT_MAX is 2147483647",
            "seed 2654435761",
            "serial 2026010101",
            "order 5552345678 shipped",
            "order 15552345678 shipped",
            "customer 5552345678 bob@corp.org",
        ],
    )
    def test_digits_in_a_row_without_a_label_are_not_reported(self, text: str) -> None:
        assert "PII_PHONE" not in _scores(text)

    @pytest.mark.parametrize("text", ["phone: 5552345678", "mobile=15552345678"])
    def test_label_makes_digits_in_a_row_a_phone_number(self, text: str) -> None:
        assert 0.40 <= _scores(text)["PII_PHONE"] < 0.65

    @pytest.mark.parametrize("before", ["phone: ", "call(", "x+"])
    @pytest.mark.parametrize("country", ["", "1", "1 ", "1-", "+1", "+1 ", "+1 (", "("])
    @pytest.mark.parametrize("separator", ["", "-", ".", " "])
    def test_number_is_matched_once_however_it_is_written(
        self,
        before: str,
        country: str,
        separator: str,
    ) -> None:
        text = f"{before}{country}{separator.join(('555', '234', '5678'))} "
        matches = DetectorRegistry(enable_patterns = ["PII_PHONE"]).detect(text)
        assert len(matches) == 1
        digits = "".join(filter(str.isdigit, matches[0].matched_text))
        assert digits.removeprefix("1") == "5552345678"


class TestIpAddressScoring:
    @pytest.mark.parametrize(
        "text",
        [
            "Client 203.0.113.7 connected",
            "client: 203.0.113.7, server: example.org",
            "ip_address: 203.0.113.7",
            "lastLoginIp=203.0.113.7",
            "X-Forwarded-For: 203.0.113.7",
            '{"remote_addr":"203.0.113.7"}',
            "visitor 203.0.113.7",
        ],
    )
    def test_address_of_a_person_is_medium(self, text: str) -> None:
        assert 0.40 <= _scores(text)["PII_IPV4"] < 0.65

    @pytest.mark.parametrize(
        "text",
        [
            "listen 10.0.0.5:8080",
            "upgraded to version 1.2.3.4",
            '203.0.113.7 - - [23/Dec/2026] "GET /ship HTTP/1.1" 200',
        ],
    )
    def test_address_without_a_label_is_not_reported(self, text: str) -> None:
        assert "PII_IPV4" not in _scores(text)

    @pytest.mark.parametrize(
        "text",
        [
            "Client 127.0.0.1 connected",
            "server: {ip: 127.0.0.1, client: 0.0.0.0}",
            "ip route 0.0.0.0/0, netmask 255.255.255.0",
        ],
    )
    def test_address_that_identifies_nobody_is_not_reported(self, text: str) -> None:
        assert "PII_IPV4" not in _scores(text)


class TestNumberRulesNeedALabel:
    @pytest.mark.parametrize(
        ("rule_id",
         "number"),
        [
            ("HEALTH_NPI",
             "1234567893"),
            ("FIN_NHS_NUMBER",
             "9434765919"),
        ],
    )
    def test_checksum_alone_is_not_reported(self, rule_id: str, number: str) -> None:
        assert rule_id not in _scores(f"value {number} end")

    @pytest.mark.parametrize(
        ("rule_id",
         "text"),
        [
            ("HEALTH_NPI",
             "npi 1234567893"),
            ("FIN_NHS_NUMBER",
             "NHS number: 943 476 5919"),
        ],
    )
    def test_label_and_checksum_are_high(self, rule_id: str, text: str) -> None:
        assert _scores(text)[rule_id] >= 0.65

    def test_label_makes_nine_digits_a_passport_number(self) -> None:
        assert _scores("passport: 987654321")["PII_PASSPORT_UK"] >= 0.40

    def test_epoch_timestamps_in_an_access_log_are_not_identifiers(self) -> None:
        log = "\n".join(
            f"{1766400000 + i * 37} 10.0.0.{i % 250} GET /health 200"
            for i in range(400)
        )
        assert not NUMBER_RULES & set(_scores(log))


class TestCooccurrence:
    def test_two_readings_of_the_same_digits_are_not_two_findings(self) -> None:
        text = "ssn or document number 234567890"
        one_rule = DetectorRegistry(enable_patterns = ["PII_PASSPORT_UK"])
        two_rules = DetectorRegistry(enable_patterns = ["PII_SSN", "PII_PASSPORT_UK"])
        alone = one_rule.detect(text)[0]
        both = {match.rule_id: match for match in two_rules.detect(text)}
        assert set(both) == {"PII_SSN", "PII_PASSPORT_UK"}
        assert both["PII_PASSPORT_UK"].score == alone.score

    def test_ssn_beside_a_card_scores_higher_than_alone(self) -> None:
        alone = _scores("value 456-78-9012")["PII_SSN"]
        beside_card = _scores("value 456-78-9012 and 4532015112830366")["PII_SSN"]
        assert beside_card == pytest.approx(alone + 0.15)

    def test_ip_address_is_reported_beside_other_personal_data(self) -> None:
        assert "PII_IPV4" not in _scores("seen from 203.0.113.7 today")
        assert "PII_IPV4" in _scores("seen from 203.0.113.7 as bob@corp.org")


class TestDetectionCost:
    def test_cost_grows_with_text_length_not_its_square(self) -> None:
        def table(rows: int) -> str:
            """
            Write rows that each hold an email, an SSN, and a phone number
            """
            rng = random.Random(1)
            return "\n".join(
                f"{i} | Person {i} | person{i}@corp.org | "
                f"{rng.randint(100, 665)}-{rng.randint(10, 99)}-"
                f"{rng.randint(1000, 9999)} | 212-555-{rng.randint(1000, 9999)}"
                for i in range(rows)
            )

        registry = DetectorRegistry()
        texts = {rows: table(rows) for rows in (500, 500 * SIZE_FACTOR)}
        assert growth(lambda rows: registry.detect(texts[rows]), 500) < LINEAR_LIMIT

    @pytest.mark.parametrize("ending", ["", "/", "_", "!"])
    @pytest.mark.parametrize(
        "hostile",
        [
            "a.",
            "a@",
            "eyJ-",
            "eyJa.",
            "MED ",
            "MRN-",
            "MED" + " " * 40,
            "xoxb-",
            "xoxb------------",
            "api_key=",
            "api_key=/",
            "api_key" + " " * 40,
            "secret_key=a/",
            "-----BEGIN ",
            "1 ",
            "12-",
            "234-56-",
            "a_",
        ],
    )
    def test_no_rule_backtracks_on_repeated_input(
        self,
        hostile: str,
        ending: str,
    ) -> None:
        def scan(length: int) -> None:
            """
            Search a hostile text of this length with every rule
            """
            text = (hostile * length)[: length] + ending
            for rule in ALL_RULES:
                for _ in rule.pattern.finditer(text):
                    pass

        assert growth(scan, 4000) < LINEAR_LIMIT

    @pytest.mark.parametrize("opening", ["MED", "MRN", "api_key", "secret_key"])
    def test_no_rule_backtracks_on_a_long_gap(self, opening: str) -> None:
        def scan(length: int) -> None:
            """
            Search a label and a gap of this length with every rule
            """
            text = opening + " " * length
            for rule in ALL_RULES:
                for _ in rule.pattern.finditer(text):
                    pass

        assert growth(scan, 4000) < LINEAR_LIMIT
