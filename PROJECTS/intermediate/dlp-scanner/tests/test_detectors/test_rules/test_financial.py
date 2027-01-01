"""
©AngelaMos | 2026
test_financial.py

Tests for card numbers, IBANs, and NHS numbers

Hypothesis builds random numbers. At most one check digit, or one pair of
them for an IBAN, may fit each number, and changing a digit has to break it.
An IBAN in a text has to be found whole, printed or compact, and must not
run on into the next word. One run tries only some of IBAN_COUNTRIES.

Tests:
  luhn_check(), iban_check(), nhs_check() - examples and random numbers
  Patterns - four card brands, and IBANs alone and in a text

Connects to:
  financial.py - the checks, the patterns, and IBAN_COUNTRIES
  registry.py - DetectorRegistry, to find IBANs in a text
"""

import re
import string
from itertools import batched

import pytest
from hypothesis import given
from hypothesis import strategies as st

from dlp_scanner.detectors.registry import DetectorRegistry
from dlp_scanner.detectors.rules.financial import (
    VISA_PATTERN,
    MASTERCARD_PATTERN,
    AMEX_PATTERN,
    DISCOVER_PATTERN,
    IBAN_COUNTRIES,
    IBAN_PATTERN,
    luhn_check,
    iban_check,
    nhs_check,
)


class TestLuhnAlgorithm:
    @pytest.mark.parametrize(
        "number",
        [
            "4532015112830366",
            "4916338506082832",
            "5425233430109903",
            "2223000048410010",
            "374245455400126",
            "6011000990139424",
        ],
    )
    def test_valid_cards_pass_luhn(self, number: str) -> None:
        assert luhn_check(number) is True

    @pytest.mark.parametrize(
        "number",
        [
            "4532015112830367",
            "1234567890123456",
            "1111111111111112",
            "9999999999999991",
        ],
    )
    def test_invalid_cards_fail_luhn(self, number: str) -> None:
        assert luhn_check(number) is False

    def test_too_short_fails(self) -> None:
        assert luhn_check("123456") is False

    def test_with_spaces(self) -> None:
        assert luhn_check("4532 0151 1283 0366") is True

    def test_with_dashes(self) -> None:
        assert luhn_check("4532-0151-1283-0366") is True


class TestIBANCheck:
    @pytest.mark.parametrize(
        "iban",
        [
            "GB29NWBK60161331926819",
            "DE89370400440532013000",
            "FR7630006000011234567890189",
            "NL91ABNA0417164300",
        ],
    )
    def test_valid_ibans(self, iban: str) -> None:
        assert iban_check(iban) is True

    @pytest.mark.parametrize(
        "iban",
        [
            "GB29NWBK60161331926818",
            "XX00INVALID",
            "DE00000000000000000000",
            "SHORT",
        ],
    )
    def test_invalid_ibans(self, iban: str) -> None:
        assert iban_check(iban) is False

    def test_iban_with_spaces(self) -> None:
        assert iban_check("GB29 NWBK 6016 1331 9268 19") is True


class TestNHSCheck:
    def test_valid_nhs_number(self) -> None:
        assert nhs_check("9434765919") is True

    def test_invalid_nhs_number(self) -> None:
        assert nhs_check("1234567890") is False

    def test_nhs_too_short(self) -> None:
        assert nhs_check("12345") is False

    def test_nhs_non_numeric(self) -> None:
        assert nhs_check("abcdefghij") is False


def _change_digit(number: str, position: int, distance: int) -> str:
    """
    Replace one digit of a number with a different one
    """
    digit = (int(number[position]) + distance) % 10
    return f"{number[: position]}{digit}{number[position + 1 :]}"


class TestCheckDigits:
    @given(
        st.text(string.digits,
                min_size = 12,
                max_size = 18),
        st.integers(0,
                    18),
        st.integers(1,
                    9),
    )
    def test_luhn(self, number: str, position: int, distance: int) -> None:
        valid = [n for n in range(10) if luhn_check(f"{number}{n}")]
        assert len(valid) == 1
        complete = f"{number}{valid[0]}"
        changed = _change_digit(complete, position % len(complete), distance)
        assert not luhn_check(changed)

    @given(
        st.text(string.digits,
                min_size = 9,
                max_size = 9),
        st.integers(0,
                    9),
        st.integers(1,
                    9),
    )
    def test_nhs(self, number: str, position: int, distance: int) -> None:
        valid = [n for n in range(10) if nhs_check(f"{number}{n}")]
        assert len(valid) <= 1
        for check_digit in valid:
            changed = _change_digit(f"{number}{check_digit}", position, distance)
            assert not nhs_check(changed)

    @given(
        st.text(string.digits,
                min_size = 14,
                max_size = 14),
        st.integers(0,
                    13),
        st.integers(1,
                    9),
    )
    def test_iban(self, account: str, position: int, distance: int) -> None:
        valid = [n for n in range(2, 99) if iban_check(f"GB{n:02}NWBK{account}")]
        assert len(valid) == 1
        changed = _change_digit(account, position, distance)
        assert not iban_check(f"GB{valid[0]:02}NWBK{changed}")


class TestCreditCardPatterns:
    def test_visa_pattern_matches(self) -> None:
        assert VISA_PATTERN.search("4532015112830366") is not None

    def test_mastercard_classic_matches(self) -> None:
        assert MASTERCARD_PATTERN.search("5425233430109903") is not None

    def test_mastercard_2series_matches(self) -> None:
        assert MASTERCARD_PATTERN.search("2223000048410010") is not None

    def test_amex_matches(self) -> None:
        assert AMEX_PATTERN.search("374245455400126") is not None

    def test_visa_with_spaces(self) -> None:
        assert VISA_PATTERN.search("4532 0151 1283 0366") is not None

    def test_visa_with_dashes(self) -> None:
        assert VISA_PATTERN.search("4532-0151-1283-0366") is not None

    @pytest.mark.parametrize(
        ("pattern",
         "card"),
        [
            (VISA_PATTERN,
             "4532015112830366"),
            (MASTERCARD_PATTERN,
             "5425233430109903"),
            (AMEX_PATTERN,
             "374245455400126"),
            (DISCOVER_PATTERN,
             "6011000990139424"),
        ],
    )
    def test_digits_of_a_fraction_are_not_a_card(
        self,
        pattern: re.Pattern[str],
        card: str,
    ) -> None:
        assert pattern.search(f"score 0.{card}") is None
        assert pattern.search(f"card no.{card}, paid") is not None
        assert pattern.search(f"{card}.0") is not None


class TestIBANPattern:
    def test_iban_pattern_matches_gb(self) -> None:
        assert IBAN_PATTERN.search("GB29NWBK60161331926819") is not None

    def test_iban_pattern_matches_de(self) -> None:
        assert IBAN_PATTERN.search("DE89370400440532013000") is not None


def _build_iban(country: str, account: str) -> str:
    """
    Put the right check digits in front of an account number
    """
    digits = "".join(str(int(char, 36)) for char in f"{account}{country}00")
    return f"{country}{98 - int(digits) % 97:02}{account}"


def _find_ibans(text: str) -> list[str]:
    """
    List the IBANs the scanner reports in a text
    """
    return [
        match.matched_text
        for match in DetectorRegistry().detect(text)
        if match.rule_id == "FIN_IBAN"
    ]


class TestIBANInText:
    @pytest.mark.parametrize(
        "iban",
        [
            "NO93 8601 1117 947",
            "BE68 5390 0754 7034",
            "GB29 NWBK 6016 1331 9268 19",
            "DE89 3704 0044 0532 0130 00",
            "ES91 2100 0418 4502 0005 1332",
            "FR76 3000 6000 0112 3456 7890 189",
            "MT84 MALT 0110 0001 2345 MTLC AST0 01S",
            "MA64 0115 1900 0001 2050 0053 4921",
        ],
    )
    @pytest.mark.parametrize("after", ["", " BIC COBADEFFXXX", " 100 EUR", ", 12 May"])
    def test_printed_and_compact_form(self, iban: str, after: str) -> None:
        assert _find_ibans(f"IBAN: {iban}{after}") == [iban]
        compact = iban.replace(" ", "")
        assert _find_ibans(f"IBAN: {compact}{after}") == [compact]

    @pytest.mark.parametrize("space", ["\u00a0", "\n", "\t"])
    def test_other_kinds_of_space(self, space: str) -> None:
        iban = "GB29 NWBK 6016 1331 9268 19".replace(" ", space)
        assert _find_ibans(f"IBAN: {iban}") == [iban]

    @pytest.mark.parametrize(
        "text",
        [
            "GB29 NWBK 6016 1331 9268 18",
            "GB29 NWBK 6016 1331 9268",
            "GB29 NWBK 6016 1331 9268 19AB",
            "GB2 9NWB K601 6133 1926 819",
            "ZZ29 NWBK 6016 1331 9268 19",
        ],
    )
    def test_wrong_checksum_length_grouping_or_country(self, text: str) -> None:
        assert _find_ibans(f"IBAN: {text}") == []

    @given(data = st.data())
    def test_every_country(self, data: st.DataObject) -> None:
        length = data.draw(st.sampled_from(sorted(IBAN_COUNTRIES)))
        country = data.draw(st.sampled_from(IBAN_COUNTRIES[length].split()))
        account = data.draw(
            st.text(
                alphabet = string.ascii_uppercase + string.digits,
                min_size = length - 4,
                max_size = length - 4,
            )
        )
        compact = _build_iban(country, account)
        printed = " ".join("".join(group) for group in batched(compact, 4))
        after = data.draw(st.sampled_from(["", " BIC", " 100", " A", ".", "\n12"]))
        for iban in (compact, printed):
            assert _find_ibans(f"account {iban}{after}") == [iban]
