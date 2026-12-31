"""
©AngelaMos | 2026
pii.py

Detection rules for SSNs, emails, phones, passports, licenses, and IPs

SSNs and US phone numbers have two rules each, both under the same ID. A
number that is written in groups, like 456-78-9012, scores higher than
the same digits in one piece, which can just as well be an order number.
Rules for bare digits set boost_needs_context, so without a keyword
nearby they stay below the default min_confidence.

Key exports:
  PII_RULES - all rules of this file

Connects to:
  base.py - DetectionRule
  registry.py - adds the rules to ALL_RULES
"""

import re

from dlp_scanner.detectors.base import DetectionRule


SSN_PATTERN = re.compile(
    r"\b(?!000|666|9\d{2})\d{3}"
    r"([- ])"
    r"(?!00)\d{2}"
    r"\1"
    r"(?!0000)\d{4}\b"
)

SSN_UNFORMATTED_PATTERN = re.compile(
    r"\b(?!000|666|9\d{2})\d{3}(?!00)\d{2}(?!0000)\d{4}\b"
)

EMAIL_PATTERN = re.compile(r"\b[a-zA-Z0-9._%+\-]{1,64}@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b")

PHONE_US_PATTERN = re.compile(
    r"\b(?=[\d(])(?!(?<!\+)(?:1[-.\s]?)?\(?\d{10}\b)"
    r"(?:1[-.\s]?)?"
    r"(?:\(?[2-9]\d{2}\)?[-.\s]?)"
    r"[2-9]\d{2}[-.\s]?\d{4}\b"
)

PHONE_US_UNFORMATTED_PATTERN = re.compile(
    r"\b(?<!\+)(?<!\+1[-.\s(])(?<!\+1[-.\s]\()1?[2-9]\d{2}[2-9]\d{6}\b"
)

PHONE_E164_PATTERN = re.compile(r"\+[1-9]\d{6,14}\b")

PASSPORT_US_PATTERN = re.compile(r"\b(?:[A-Z]\d{8}|[A-Z]{1,2}\d{6,7})\b")

PASSPORT_UK_PATTERN = re.compile(r"\b\d{9}\b")

IPV4_PATTERN = re.compile(
    r"\b(?!(?:0{1,3}|127|255)\.)"
    r"(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
)

DRIVERS_LICENSE_CA_PATTERN = re.compile(r"\b[A-Z]\d{7}\b")
DRIVERS_LICENSE_FL_PATTERN = re.compile(r"\b[A-Z]\d{3}([- ]?)\d{3}\1\d{2}\1\d{3}\1\d\b")
DRIVERS_LICENSE_IL_PATTERN = re.compile(r"\b[A-Z]\d{3}([- ]?)\d{4}\1\d{4}\b")


def _validate_ssn(value: str) -> bool:
    """
    Validate SSN area, group, and serial numbers
    """
    digits = value.replace("-", "").replace(" ", "")
    if len(digits) != 9 or not digits.isdigit():
        return False

    area = int(digits[0 : 3])
    group = int(digits[3 : 5])
    serial = int(digits[5 : 9])

    if area in {0, 666} or area >= 900:
        return False
    if group == 0:
        return False
    return serial != 0


SSN_CONTEXT = [
    "ssn",
    "social security",
    "social security number",
    "ss#",
    "taxpayer id",
    "sin",
    "tax id",
]

SSN_FRAMEWORKS = [
    "HIPAA",
    "CCPA",
    "GLBA",
    "GDPR",
]

EMAIL_CONTEXT = [
    "email",
    "email address",
    "e-mail",
    "mail",
    "contact",
    "reach at",
]

PHONE_CONTEXT = [
    "phone",
    "phone number",
    "mobile",
    "mobile phone",
    "cell",
    "cell phone",
    "tel",
    "telephone",
    "fax",
    "contact number",
    "call",
]

PHONE_FRAMEWORKS = [
    "GDPR",
    "CCPA",
    "HIPAA",
]

IPV4_CONTEXT = [
    "ip",
    "ipv4",
    "client",
    "visitor",
    "remote addr",
    "remote address",
    "x-forwarded-for",
]

PASSPORT_CONTEXT = [
    "passport",
    "pass no",
    "travel document",
    "passport number",
    "document number",
]

DRIVERS_LICENSE_CONTEXT = [
    "driver's license",
    "drivers license",
    "driver license",
    "dl#",
    "dl number",
    "license number",
    "licence number",
]

PII_RULES: list[DetectionRule] = [
    DetectionRule(
        rule_id = "PII_SSN",
        rule_name = "US Social Security Number",
        pattern = SSN_PATTERN,
        base_score = 0.45,
        context_keywords = SSN_CONTEXT,
        validator = _validate_ssn,
        boost_needs_context = True,
        compliance_frameworks = SSN_FRAMEWORKS,
    ),
    DetectionRule(
        rule_id = "PII_SSN",
        rule_name = "US Social Security Number",
        pattern = SSN_UNFORMATTED_PATTERN,
        base_score = 0.15,
        context_keywords = SSN_CONTEXT,
        validator = _validate_ssn,
        boost_needs_context = True,
        compliance_frameworks = SSN_FRAMEWORKS,
    ),
    DetectionRule(
        rule_id = "PII_EMAIL",
        rule_name = "Email Address",
        pattern = EMAIL_PATTERN,
        base_score = 0.30,
        context_keywords = EMAIL_CONTEXT,
        compliance_frameworks = ["GDPR",
                                 "CCPA"],
    ),
    DetectionRule(
        rule_id = "PII_PHONE",
        rule_name = "US Phone Number",
        pattern = PHONE_US_PATTERN,
        base_score = 0.25,
        context_keywords = PHONE_CONTEXT,
        compliance_frameworks = PHONE_FRAMEWORKS,
    ),
    DetectionRule(
        rule_id = "PII_PHONE",
        rule_name = "US Phone Number",
        pattern = PHONE_US_UNFORMATTED_PATTERN,
        base_score = 0.15,
        context_keywords = PHONE_CONTEXT,
        boost_needs_context = True,
        compliance_frameworks = PHONE_FRAMEWORKS,
    ),
    DetectionRule(
        rule_id = "PII_PHONE_INTL",
        rule_name = "International Phone Number",
        pattern = PHONE_E164_PATTERN,
        base_score = 0.30,
        context_keywords = PHONE_CONTEXT,
        compliance_frameworks = ["GDPR",
                                 "CCPA"],
    ),
    DetectionRule(
        rule_id = "PII_PASSPORT_US",
        rule_name = "US Passport Number",
        pattern = PASSPORT_US_PATTERN,
        base_score = 0.15,
        context_keywords = PASSPORT_CONTEXT,
        compliance_frameworks = ["GDPR",
                                 "CCPA"],
    ),
    DetectionRule(
        rule_id = "PII_PASSPORT_UK",
        rule_name = "UK Passport Number",
        pattern = PASSPORT_UK_PATTERN,
        base_score = 0.10,
        context_keywords = PASSPORT_CONTEXT,
        boost_needs_context = True,
        compliance_frameworks = ["GDPR"],
    ),
    DetectionRule(
        rule_id = "PII_IPV4",
        rule_name = "IPv4 Address",
        pattern = IPV4_PATTERN,
        base_score = 0.15,
        context_keywords = IPV4_CONTEXT,
        compliance_frameworks = ["GDPR"],
    ),
    DetectionRule(
        rule_id = "PII_DRIVERS_LICENSE",
        rule_name = "US Driver's License (CA)",
        pattern = DRIVERS_LICENSE_CA_PATTERN,
        base_score = 0.10,
        context_keywords = DRIVERS_LICENSE_CONTEXT,
        compliance_frameworks = ["CCPA",
                                 "HIPAA"],
    ),
    DetectionRule(
        rule_id = "PII_DRIVERS_LICENSE_FL",
        rule_name = "US Driver's License (FL)",
        pattern = DRIVERS_LICENSE_FL_PATTERN,
        base_score = 0.10,
        context_keywords = DRIVERS_LICENSE_CONTEXT,
        compliance_frameworks = ["CCPA",
                                 "HIPAA"],
    ),
    DetectionRule(
        rule_id = "PII_DRIVERS_LICENSE_IL",
        rule_name = "US Driver's License (IL)",
        pattern = DRIVERS_LICENSE_IL_PATTERN,
        base_score = 0.10,
        context_keywords = DRIVERS_LICENSE_CONTEXT,
        compliance_frameworks = ["CCPA",
                                 "HIPAA"],
    ),
]
