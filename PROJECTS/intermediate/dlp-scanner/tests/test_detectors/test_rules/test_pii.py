"""
©AngelaMos | 2026
test_pii.py

Tests for the patterns of the PII rules

Values that only look right must not match, such as an SSN that starts with
666, or an IP address like 127.0.0.1 that leads to nobody. Passports and
licenses are looked for by the registry, because they score too low without
a label. Digits that are no phone number are tested in test_registry.py.

Tests:
  Patterns - SSNs, emails, US phone numbers, and IPv4 addresses
  Document numbers - US passports, and licenses from Florida and Illinois

Connects to:
  pii.py - the patterns and _validate_ssn()
  registry.py - DetectorRegistry
"""

import pytest

from dlp_scanner.detectors.registry import DetectorRegistry
from dlp_scanner.detectors.rules.pii import (
    SSN_PATTERN,
    EMAIL_PATTERN,
    PHONE_US_PATTERN,
    IPV4_PATTERN,
    _validate_ssn,
)


class TestSSNPattern:
    @pytest.mark.parametrize(
        "text",
        [
            "234-56-7890",
            "567-89-0123",
            "001-01-0001",
            "899-99-9999",
        ],
    )
    def test_valid_ssns_match(self, text: str) -> None:
        assert SSN_PATTERN.search(text) is not None

    @pytest.mark.parametrize(
        "text",
        [
            "000-45-6789",
            "666-45-6789",
            "900-45-6789",
            "999-45-6789",
            "123-00-6789",
            "123-45-0000",
        ],
    )
    def test_invalid_ssns_rejected(self, text: str) -> None:
        assert SSN_PATTERN.search(text) is None


class TestSSNValidation:
    def test_valid_ssn(self) -> None:
        assert _validate_ssn("234-56-7890") is True

    def test_invalid_area_000(self) -> None:
        assert _validate_ssn("000-45-6789") is False

    def test_invalid_area_666(self) -> None:
        assert _validate_ssn("666-45-6789") is False

    def test_invalid_area_900_plus(self) -> None:
        assert _validate_ssn("950-45-6789") is False

    def test_invalid_group_00(self) -> None:
        assert _validate_ssn("123-00-6789") is False

    def test_invalid_serial_0000(self) -> None:
        assert _validate_ssn("123-45-0000") is False

    def test_bare_format(self) -> None:
        assert _validate_ssn("234567890") is True

    def test_non_numeric(self) -> None:
        assert _validate_ssn("abc-de-fghi") is False


class TestEmailPattern:
    @pytest.mark.parametrize(
        "text",
        [
            "user@example.com",
            "first.last@company.org",
            "user+tag@domain.co.uk",
            "test_email@test.museum",
        ],
    )
    def test_valid_emails_match(self, text: str) -> None:
        assert EMAIL_PATTERN.search(text) is not None

    @pytest.mark.parametrize(
        "text",
        [
            "not-an-email",
            "@nodomain",
            "user@",
            "user@.com",
        ],
    )
    def test_invalid_emails_rejected(self, text: str) -> None:
        assert EMAIL_PATTERN.search(text) is None


class TestPhoneUSPattern:
    @pytest.mark.parametrize(
        "text",
        [
            "(555) 234-5678",
            "555-234-5678",
            "555.234.5678",
            "+1 555-234-5678",
            "1-555-234-5678",
        ],
    )
    def test_valid_phones_match(self, text: str) -> None:
        assert PHONE_US_PATTERN.search(text) is not None


class TestDocumentNumbers:
    @pytest.mark.parametrize(
        ("text",
         "rule_id",
         "value"),
        [
            (
                "US passport number: A12345678",
                "PII_PASSPORT_US",
                "A12345678",
            ),
            ("passport AB123456",
             "PII_PASSPORT_US",
             "AB123456"),
            ("passport_no: C1234567",
             "PII_PASSPORT_US",
             "C1234567"),
            (
                "driver license W426-545-30-761-0",
                "PII_DRIVERS_LICENSE_FL",
                "W426-545-30-761-0",
            ),
            (
                "driver license W426 545 30 761 0",
                "PII_DRIVERS_LICENSE_FL",
                "W426 545 30 761 0",
            ),
            (
                "driver license W426545307610",
                "PII_DRIVERS_LICENSE_FL",
                "W426545307610",
            ),
            (
                "driver license P142-4558-7924",
                "PII_DRIVERS_LICENSE_IL",
                "P142-4558-7924",
            ),
            (
                "driver license P14245587924",
                "PII_DRIVERS_LICENSE_IL",
                "P14245587924",
            ),
        ],
    )
    def test_labeled_number_is_found_as_printed(
        self,
        text: str,
        rule_id: str,
        value: str,
    ) -> None:
        found = [m for m in DetectorRegistry().detect(text) if m.rule_id == rule_id]
        assert [match.matched_text for match in found] == [value]
        assert found[0].score >= 0.40

    @pytest.mark.parametrize(
        "text",
        [
            "driver license W426-54530-7610",
            "driver license P1424-558-7924",
            "driver license P142-4558 7924",
            "passport A1234-5678",
            "passport A123456789",
        ],
    )
    def test_other_groupings_are_not_a_document_number(self, text: str) -> None:
        found = {match.rule_id for match in DetectorRegistry().detect(text)}
        assert not {rule for rule in found if "LICENSE" in rule or "PASSPORT" in rule}


class TestIPv4Pattern:
    @pytest.mark.parametrize(
        "text",
        [
            "192.168.1.1",
            "10.0.0.1",
            "172.16.0.1",
            "1.0.0.0",
            "126.255.255.255",
            "128.127.0.0",
            "254.0.0.255",
        ],
    )
    def test_valid_ips_match(self, text: str) -> None:
        assert IPV4_PATTERN.search(text) is not None

    @pytest.mark.parametrize(
        "text",
        [
            "127.0.0.1",
            "http://127.0.0.1:8080/",
            "127.255.255.254",
            "0.0.0.0",
            "0.0.0.0/0",
            "000.000.000.000",
            "255.255.255.255",
            "255.255.240.0",
        ],
    )
    def test_addresses_that_identify_nobody_are_rejected(self, text: str) -> None:
        assert IPV4_PATTERN.search(text) is None

    @pytest.mark.parametrize(
        "text",
        [
            "256.1.1.1",
            "1.1.1.256",
            "999.999.999.999",
        ],
    )
    def test_invalid_ips_rejected(self, text: str) -> None:
        assert IPV4_PATTERN.search(text) is None
