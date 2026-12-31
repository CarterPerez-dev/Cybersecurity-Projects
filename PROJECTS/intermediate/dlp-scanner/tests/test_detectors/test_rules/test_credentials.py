"""
©AngelaMos | 2026
test_credentials.py

Tests for the credential rules

Keys with a fixed prefix are only matched against their pattern. The generic
rule mostly runs in the registry, because its match has to be the value
without the label in front. Slashes or padding must not cut that value
short, and a file path behind a label like secret_key is not a key.

Tests:
  Patterns - AWS, GitHub PATs, JWT, Stripe, Slack, and private keys
  CRED_GENERIC_API_KEY - syntaxes, values with slashes, and file paths

Connects to:
  credentials.py - the patterns
  registry.py - DetectorRegistry
"""

import pytest

from dlp_scanner.detectors.registry import DetectorRegistry
from dlp_scanner.detectors.rules.credentials import (
    AWS_ACCESS_KEY_PATTERN,
    GITHUB_CLASSIC_PAT_PATTERN,
    GITHUB_FINE_GRAINED_PATTERN,
    JWT_PATTERN,
    STRIPE_KEY_PATTERN,
    SLACK_TOKEN_PATTERN,
    PRIVATE_KEY_PATTERN,
    GENERIC_API_KEY_PATTERN,
)


TOKEN = "Zk3v9QmT7xLr2Wd8Bn5YcH1p"
AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"


def _api_key_values(text: str) -> list[str]:
    """
    Values the generic API key rule reports in a text
    """
    return [
        m.matched_text
        for m in DetectorRegistry().detect(text)
        if m.rule_id == "CRED_GENERIC_API_KEY"
    ]


class TestAWSAccessKey:
    def test_long_term_key_matches(self) -> None:
        assert (AWS_ACCESS_KEY_PATTERN.search("AKIAIOSFODNN7EXAMPLE") is not None)

    def test_session_key_matches(self) -> None:
        assert (AWS_ACCESS_KEY_PATTERN.search("ASIAQWERTYUIOP123456") is not None)

    def test_invalid_prefix_rejected(self) -> None:
        assert (AWS_ACCESS_KEY_PATTERN.search("ABCDIOSFODNN7EXAMPLE") is None)


class TestGitHubTokens:
    def test_classic_pat_matches(self) -> None:
        token = "ghp_" + "a" * 36
        assert (GITHUB_CLASSIC_PAT_PATTERN.search(token) is not None)

    def test_fine_grained_pat_matches(self) -> None:
        token = "github_pat_" + "a" * 22 + "_" + "b" * 59
        assert (GITHUB_FINE_GRAINED_PATTERN.search(token) is not None)

    def test_invalid_prefix_rejected(self) -> None:
        assert (GITHUB_CLASSIC_PAT_PATTERN.search("xyz_" + "a" * 36) is None)


class TestJWT:
    def test_jwt_matches(self) -> None:
        token = ("eyJhbGciOiJIUzI1NiJ9"
                 ".eyJzdWIiOiIxMjM0NTY3ODkwIn0"
                 ".abc123def456")
        assert JWT_PATTERN.search(token) is not None

    def test_non_jwt_rejected(self) -> None:
        assert (JWT_PATTERN.search("not.a.jwt.token") is None)


class TestStripeKey:
    @pytest.mark.parametrize(
        "key",
        [
            "sk_test_" + "a" * 24,
            "sk_live_" + "b" * 24,
            "pk_test_" + "c" * 24,
            "pk_live_" + "d" * 30,
        ],
    )
    def test_stripe_keys_match(self, key: str) -> None:
        assert STRIPE_KEY_PATTERN.search(key) is not None

    def test_invalid_stripe_key(self) -> None:
        assert (STRIPE_KEY_PATTERN.search("sk_invalid_abc") is None)


class TestSlackToken:
    @pytest.mark.parametrize(
        "token",
        [
            "xoxb-" + "a" * 20,
            "xoxp-" + "b" * 30,
            "xoxa-" + "c" * 15,
        ],
    )
    def test_slack_tokens_match(self, token: str) -> None:
        assert (SLACK_TOKEN_PATTERN.search(token) is not None)

    @pytest.mark.parametrize(
        "token",
        [
            "xoxb-" + "1" * 11 + "-" + "2" * 11 + "-" + TOKEN,
            "xoxb-" + "1" * 12 + "-" + "2" * 13 + "-" + TOKEN,
            "xoxp-" + ("3" * 12 + "-") * 3 + "0123456789abcdef" * 2,
        ],
    )
    def test_match_covers_the_whole_token(self, token: str) -> None:
        match = SLACK_TOKEN_PATTERN.search(f"slack = {token}\n")
        assert match is not None
        assert match.group() == token


class TestPrivateKey:
    @pytest.mark.parametrize(
        "header",
        [
            "-----BEGIN RSA PRIVATE KEY-----",
            "-----BEGIN EC PRIVATE KEY-----",
            "-----BEGIN PRIVATE KEY-----",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "-----BEGIN ENCRYPTED PRIVATE KEY-----",
            "-----BEGIN PGP PRIVATE KEY BLOCK-----",
        ],
    )
    def test_private_key_headers_match(self, header: str) -> None:
        assert (PRIVATE_KEY_PATTERN.search(header) is not None)

    @pytest.mark.parametrize(
        "header",
        [
            "-----BEGIN PUBLIC KEY-----",
            "-----BEGIN PGP PUBLIC KEY BLOCK-----",
            "-----BEGIN CERTIFICATE-----",
        ],
    )
    def test_public_material_rejected(self, header: str) -> None:
        assert (PRIVATE_KEY_PATTERN.search(header) is None)


class TestGenericAPIKey:
    @pytest.mark.parametrize(
        "text",
        [
            'api_key = "abcdef1234567890abcdef"',
            "API_KEY: abcdef1234567890abcdef",
            "secret_key='very_secret_key_value_12345'",
            'access_key = "abc123def456ghi789jkl012"',
        ],
    )
    def test_generic_api_keys_match(self, text: str) -> None:
        assert (GENERIC_API_KEY_PATTERN.search(text) is not None)

    @pytest.mark.parametrize(
        "text",
        [
            f"CONFIG = {{'api_key': '{TOKEN}'}}",
            f'{{"level":"info","api_key": "{TOKEN}"}}',
            f"'api_key' => '{TOKEN}',",
            f'apiKey := "{TOKEN}"',
            f"api-token={TOKEN}&page=2",
            f"API Key: {TOKEN}",
        ],
    )
    def test_value_is_found_in_every_assignment_syntax(self, text: str) -> None:
        assert _api_key_values(text) == [TOKEN]

    @pytest.mark.parametrize(
        "name",
        [
            "aws_secret_access_key = ",
            "AWS_SECRET_ACCESS_KEY=",
            '"SecretAccessKey": "',
            "Secret access key: ",
        ],
    )
    def test_aws_secret_with_slashes_is_matched_whole(self, name: str) -> None:
        assert _api_key_values(name + AWS_SECRET) == [AWS_SECRET]

    @pytest.mark.parametrize(
        "value",
        [
            "A" * 64 + "SECRETTAIL",
            "wJalrXUtnFEMIaK7MDENGbPxRfiC/YEXAMPLEKEY",
            "c2VjcmV0L2tleSt3aXRoL3BhZGRpbmc/YQ==",
            "c2VjcmV0LWtleS13aXRoLXBhZGRpbmcteQ==",
            "JBSWY3DPEHPK3PXPJBSWY3DPEI======",
        ],
    )
    def test_no_part_of_a_long_value_is_left_out(self, value: str) -> None:
        assert _api_key_values(f"secret_key = {value}\n") == [value]

    def test_value_that_goes_on_behind_an_equals_sign_is_found(self) -> None:
        assert _api_key_values(f"api_key={TOKEN}=more/of/it") == [TOKEN]

    @pytest.mark.parametrize(
        "path",
        [
            "/etc/myapp/secrets/api_key_production",
            "./config/secrets/production.key",
            "../shared/secrets/production.key",
            "config/secrets/production/api.key",
            "prod/payments/database/password",
            "/Users/Shared/Keys2/production",
        ],
    )
    def test_file_paths_are_not_keys(self, path: str) -> None:
        assert _api_key_values(f"secret_key: {path}\n") == []
