"""
©AngelaMos | 2026
test_auth_scanner.py

Tests for the authentication scanner

Every test gives the target one way to treat tokens and checks the verdict.
One of the targets is the API of this project, which has to pass. An answer
that shows neither open nor protected access has to raise
ScanInconclusiveError.

Tests:
  AuthScanner - open endpoints, and redirects to a login page
  AuthScanner - weak secrets, unsigned tokens, and invalid ones

Connects to:
  auth_scanner.py - the scanner under test
  fake_target.py - handlers, and the requests that arrived
  conftest.py - target, and client and account for the API of this project
"""

import base64
import json
import secrets

import jwt
import pytest
import requests
from fastapi.testclient import TestClient

from scanners import AuthScanner, ScanInconclusiveError
from schemas.test_result_schemas import TestResultCreate as ScanResult
from tests.fake_target import (
    Answer,
    FakeTarget,
    Handler,
    SentRequest,
    answer,
)


JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJtZSJ9.c2lnbmF0dXJl"


def scan(token: str | None = None) -> ScanResult:
    """
    Run the authentication test
    """
    return AuthScanner("http://target.test/scans/", token).scan()


def bearer(request: SentRequest) -> str:
    """
    Read the token of a request
    """
    return request.headers.get("Authorization", "").removeprefix("Bearer ")


def accept_only(token: str) -> Handler:
    """
    Build a handler that serves one token and refuses all others
    """
    return lambda request: (200 if bearer(request) == token else 401, {}, "{}")


@pytest.mark.parametrize("with_token", [True, False])
def test_the_api_of_this_project_passes(
    client: TestClient,
    account: dict[str,
                  str],
    target: FakeTarget,
    with_token: bool,
) -> None:
    def pass_on(request: SentRequest) -> Answer:
        response = client.get(request.path, headers = request.headers)
        return response.status_code, dict(response.headers), response.text

    target.handler = pass_on
    token = account["Authorization"].removeprefix("Bearer ")

    assert scan(token if with_token else None).status == "safe"


@pytest.mark.parametrize("status", [200, 204])
def test_open_endpoint_is_reported(target: FakeTarget, status: int) -> None:
    target.handler = answer(status, "")
    result = scan(JWT)

    assert (result.status, result.severity) == ("vulnerable", "high")
    assert "Authorization" not in target.sent[0].headers


@pytest.mark.parametrize("token", [None, JWT])
@pytest.mark.parametrize(
    "login_page",
    [
        "http://target.test/accounts/login/?next=/scans/",
        "http://target.test/users/sign_in",
        "http://target.test/wp-login.php",
        "https://auth.other.test/?rd=http://target.test/scans/",
        "https://sso.other.test/oauth2/authorize?client_id=1",
    ],
)
def test_redirect_to_a_login_page_is_a_refusal(
    target: FakeTarget,
    login_page: str,
    token: str | None,
) -> None:
    def handler(request: SentRequest) -> Answer:
        if request.url == login_page or bearer(request) == JWT:
            return 200, {}, "{}"
        return 302, {"Location": login_page}, ""

    target.handler = handler
    result = scan(token)

    assert result.status == "safe"
    assert result.evidence_json["missing_auth_test"]["answered_by"] == login_page
    assert result.evidence_json["invalid_token_test"]["tokens_tested"] == 10


def test_open_endpoint_behind_a_harmless_redirect_is_reported(
    target: FakeTarget,
) -> None:
    def handler(request: SentRequest) -> Answer:
        if request.url.startswith("https://"):
            return 200, {}, "{}"
        return 301, {"Location": request.url.replace("http://", "https://")}, ""

    target.handler = handler

    assert "without authentication" in scan().details


@pytest.mark.parametrize("token", [None, JWT])
@pytest.mark.parametrize("address", ["/v2/scans/", "/", "/authors/", "/blog-insights"])
def test_redirect_to_an_unknown_address_gets_no_verdict(
    target: FakeTarget,
    address: str,
    token: str | None,
) -> None:
    def handler(request: SentRequest) -> Answer:
        if request.path == address:
            return 200, {}, "{}"
        return 301, {"Location": address}, ""

    target.handler = handler

    with pytest.raises(ScanInconclusiveError, match = f"http://target.test{address} "):
        scan(token)


def test_unsigned_token_is_reported(target: FakeTarget) -> None:
    def handler(request: SentRequest) -> Answer:
        header = bearer(request).partition(".")[0]
        if not header.startswith("eyJ"):
            return 401, {}, "{}"
        decoded = json.loads(base64.urlsafe_b64decode(header + "=="))
        accepted = decoded["alg"] == "none" or bearer(request) == JWT
        return 200 if accepted else 401, {}, "{}"

    target.handler = handler

    assert "None Algorithm" in scan(JWT).details


@pytest.mark.filterwarnings("ignore::jwt.InsecureKeyLengthWarning")
class TestSigningSecret:
    """
    Secrets that sign the supplied token
    """
    @pytest.mark.parametrize("algorithm", ["HS256", "HS384", "HS512"])
    @pytest.mark.parametrize(
        "secret",
        [
            "secret",
            "a-string-secret-at-least-256-bits-long",
            "09d25e094faa6ca2556c818166b7a9563b93f7099f6f0f4caa6cf63b88e8d3e7",
        ],
        ids = ["word",
               "jwt.io example",
               "FastAPI tutorial"],
    )
    def test_published_secret_is_reported_without_a_forged_request(
        self,
        target: FakeTarget,
        secret: str,
        algorithm: str,
    ) -> None:
        token = jwt.encode({"sub": "me"}, secret, algorithm)
        target.handler = accept_only(token)

        result = scan(token)

        assert (result.status, result.severity) == ("vulnerable", "critical")
        assert "Weak" in result.details
        assert result.evidence_json["secret"] == secret
        assert {bearer(request) for request in target.sent} == {"", token}

    def test_random_secret_passes(self, target: FakeTarget) -> None:
        token = jwt.encode({"sub": "me"}, secrets.token_hex(32))
        target.handler = accept_only(token)

        assert scan(token).status == "safe"

    def test_token_of_another_api_says_nothing_about_the_target(
        self,
        target: FakeTarget,
    ) -> None:
        target.handler = answer(401)

        with pytest.raises(ScanInconclusiveError, match = "supplied token"):
            scan(jwt.encode({"sub": "me"}, "secret"))

    @pytest.mark.parametrize(
        "token",
        ["not.a.jwt",
         "MTIz.e30.c2ln",
         "eyJhbGciOiJSUzI1NiJ9.e30.c2ln"],
        ids = ["no JSON",
               "no object",
               "RS256"],
    )
    def test_token_without_a_shared_secret_is_not_checked(
        self,
        target: FakeTarget,
        token: str,
    ) -> None:
        target.handler = accept_only(token)

        assert scan(token).status == "safe"


def test_clean_verdict_tells_which_checks_did_not_run(target: FakeTarget) -> None:
    target.handler = accept_only(JWT)

    assert "no token was supplied" in scan().details
    assert "no token was supplied" not in scan(JWT).details


def test_missing_signature_check_is_reported(target: FakeTarget) -> None:
    signed = JWT.rpartition(".")[0]
    target.handler = lambda request: (
        200 if bearer(request).startswith(signed) else 401, {}, "{}"
    )

    assert "Signature Not Verified" in scan(JWT).details


@pytest.mark.parametrize("status", [400, 404, 405, 410, 422, 500])
def test_answer_that_shows_no_access_control_gets_no_verdict(
    target: FakeTarget,
    status: int,
) -> None:
    target.handler = answer(status)

    with pytest.raises(ScanInconclusiveError, match = str(status)):
        scan()


def test_refused_token_does_not_vouch_for_the_jwt_checks(target: FakeTarget) -> None:
    target.handler = answer(401)

    with pytest.raises(ScanInconclusiveError, match = "token"):
        scan(JWT)


def test_dropped_token_counts_as_refused(target: FakeTarget) -> None:
    def handler(request: SentRequest) -> Answer:
        if "passwd" in bearer(request):
            raise requests.ConnectionError("Connection reset by peer")
        return 401, {}, "{}"

    target.handler = handler
    result = scan()

    assert result.status == "safe"
    assert result.evidence_json["invalid_token_test"]["tokens_tested"] == 9


def test_no_answer_to_any_invalid_token_gets_no_verdict(target: FakeTarget) -> None:
    def handler(request: SentRequest) -> Answer:
        if "Authorization" in request.headers:
            raise requests.ConnectionError("Connection reset by peer")
        return 401, {}, "{}"

    target.handler = handler

    with pytest.raises(ScanInconclusiveError):
        scan()


@pytest.mark.parametrize("token", [None, JWT])
def test_accepted_invalid_token_is_reported(
    target: FakeTarget,
    token: str | None,
) -> None:
    target.handler = lambda request: (
        200 if bearer(request) in {"admin", JWT} else 401, {}, "{}"
    )

    assert "Invalid tokens accepted" in scan(token).details


def test_correct_token_check_passes(target: FakeTarget) -> None:
    target.handler = accept_only(JWT)

    assert scan(JWT).status == "safe"


def test_session_cookie_does_not_log_forged_tokens_in(target: FakeTarget) -> None:
    def handler(request: SentRequest) -> Answer:
        known = bearer(request
                       ) == JWT or "session=1" in request.headers.get("Cookie",
                                                                      "")
        return 200 if known else 401, {"Set-Cookie": "session=1"} if known else {}, "{}"

    target.handler = handler

    assert scan(JWT).status == "safe"
