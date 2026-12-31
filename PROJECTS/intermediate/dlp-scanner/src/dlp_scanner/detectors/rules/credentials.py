"""
©AngelaMos | 2026
credentials.py

Detection rules for API keys, tokens, and private keys

Most of these start with a fixed prefix or header, so a match is strong
evidence without any context and starts with a high score. The generic
rule needs a label like api_key in front, and names the key itself with
the group "value", so that the label is not part of the match. A value
with slashes has to mix capitals, small letters, and digits, or file
paths would count as keys.

Key exports:
  CREDENTIAL_RULES - AWS, GitHub, JWT, Stripe, Slack, private and other keys

Connects to:
  base.py - DetectionRule
  registry.py - adds the rules to ALL_RULES
"""

import re

from dlp_scanner.detectors.base import DetectionRule


AWS_ACCESS_KEY_PATTERN = re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b")

GITHUB_CLASSIC_PAT_PATTERN = re.compile(r"\bghp_[a-zA-Z0-9]{36}\b")

GITHUB_FINE_GRAINED_PATTERN = re.compile(
    r"\bgithub_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{59}\b"
)

GITHUB_OAUTH_PATTERN = re.compile(r"\bgho_[a-zA-Z0-9]{36}\b")

GITHUB_APP_PATTERN = re.compile(r"\bghs_[a-zA-Z0-9]{36}\b")

JWT_PATTERN = re.compile(
    r"(?<![a-zA-Z0-9_-])eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\b"
)

STRIPE_KEY_PATTERN = re.compile(r"\b(?:sk|pk)_(?:test|live)_[a-zA-Z0-9]{24,}\b")

SLACK_TOKEN_PATTERN = re.compile(r"\bxox[baprs]-[a-zA-Z0-9\-]{10,}\b")

BASE64_LOOKAHEAD: str = r"[a-zA-Z0-9/+]{0,39}"
GENERIC_API_KEY_PATTERN = re.compile(
    r"(?i:(?:api|access|secret)[_\- ]?key|api[_\- ]?token)"
    r"['\"]?\s*(?::=|=>|[:=])\s*['\"]?"
    r"(?P<value>"
    r"[a-zA-Z0-9\-_.+]{20,}=*(?![a-zA-Z0-9\-_.+/])"
    r"|(?!/)"
    rf"(?={BASE64_LOOKAHEAD}[a-z])(?={BASE64_LOOKAHEAD}[A-Z])(?={BASE64_LOOKAHEAD}\d)"
    r"[a-zA-Z0-9/+]{20,}={0,2}"
    r")"
)

PRIVATE_KEY_PATTERN = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?"
    r"PRIVATE KEY(?: BLOCK)?-----"
)

API_KEY_CONTEXT = [
    "api_key",
    "apikey",
    "api key",
    "secret",
    "token",
    "authorization",
    "bearer",
    "credential",
    "password",
    "access_key",
]

CREDENTIAL_RULES: list[DetectionRule] = [
    DetectionRule(
        rule_id = "CRED_AWS_ACCESS_KEY",
        rule_name = "AWS Access Key ID",
        pattern = AWS_ACCESS_KEY_PATTERN,
        base_score = 0.85,
        context_keywords = [
            "aws",
            "amazon",
            "access_key",
            "aws_access_key_id",
        ],
    ),
    DetectionRule(
        rule_id = "CRED_GITHUB_TOKEN",
        rule_name = "GitHub Personal Access Token",
        pattern = GITHUB_CLASSIC_PAT_PATTERN,
        base_score = 0.90,
        context_keywords = ["github",
                            "token",
                            "pat"],
    ),
    DetectionRule(
        rule_id = "CRED_GITHUB_FINE_GRAINED",
        rule_name = "GitHub Fine-Grained PAT",
        pattern = GITHUB_FINE_GRAINED_PATTERN,
        base_score = 0.90,
        context_keywords = ["github",
                            "token"],
    ),
    DetectionRule(
        rule_id = "CRED_GITHUB_OAUTH",
        rule_name = "GitHub OAuth Token",
        pattern = GITHUB_OAUTH_PATTERN,
        base_score = 0.90,
        context_keywords = ["github",
                            "oauth"],
    ),
    DetectionRule(
        rule_id = "CRED_GITHUB_APP",
        rule_name = "GitHub App Token",
        pattern = GITHUB_APP_PATTERN,
        base_score = 0.90,
        context_keywords = ["github",
                            "app"],
    ),
    DetectionRule(
        rule_id = "CRED_JWT",
        rule_name = "JSON Web Token",
        pattern = JWT_PATTERN,
        base_score = 0.70,
        context_keywords = [
            "jwt",
            "token",
            "bearer",
            "authorization",
        ],
    ),
    DetectionRule(
        rule_id = "CRED_STRIPE_KEY",
        rule_name = "Stripe API Key",
        pattern = STRIPE_KEY_PATTERN,
        base_score = 0.90,
        context_keywords = [
            "stripe",
            "payment",
            "api_key",
        ],
    ),
    DetectionRule(
        rule_id = "CRED_SLACK_TOKEN",
        rule_name = "Slack Token",
        pattern = SLACK_TOKEN_PATTERN,
        base_score = 0.85,
        context_keywords = [
            "slack",
            "token",
            "webhook",
        ],
    ),
    DetectionRule(
        rule_id = "CRED_GENERIC_API_KEY",
        rule_name = "Generic API Key",
        pattern = GENERIC_API_KEY_PATTERN,
        base_score = 0.50,
        context_keywords = API_KEY_CONTEXT,
    ),
    DetectionRule(
        rule_id = "CRED_PRIVATE_KEY",
        rule_name = "Private Key",
        pattern = PRIVATE_KEY_PATTERN,
        base_score = 0.95,
        context_keywords = [
            "private key",
            "rsa",
            "ssh",
            "certificate",
        ],
    ),
]
