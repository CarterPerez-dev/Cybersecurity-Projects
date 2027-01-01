"""
©AngelaMos | 2026
test_errors.py

Tests for the shape of an error, and for the ID that leads to it in the log

A signed-in user causes one error for each status, in the services as well
as in the framework. An error that nobody handles is caused by taking the
sessions away from the database manager.

Tests:
  Every error has the keys of ErrorDetail, and keeps the headers of its kind
  An unhandled error names its ID, but not its reason
  An ID that was sent is used in the answer and in the log, or else a new one

Connects to:
  factory.py, correlation.py - the handlers and the middleware under test
  error_schemas.py - ErrorDetail, what the API documentation promises
  conftest.py - client, strict_client and test_user
"""

import uuid
from typing import Any

import pytest
from httpx import AsyncClient, Response
from structlog.contextvars import merge_contextvars
from structlog.testing import capture_logs

from config import CORRELATION_ID_HEADER, settings
from core.database import sessionmanager
from core.error_schemas import ErrorDetail
from user.User import User


URL_HEALTH = "/health"
URL_HEALTH_DETAILED = "/health/detailed"
URL_ME = "/v1/auth/me"
URL_CHANGE_PASSWORD = "/v1/auth/change-password"
URL_USERS = "/v1/users"
URL_PROGRAMS = "/v1/programs"
URL_ADMIN_STATS = "/v1/admin/stats"

WRONG_PASSWORD = {
    "current_password": "WrongPassword123",
    "new_password": "NewTestPass456",
}

SENT_ID = "support-4711"

DEFAULT_LIMIT = int(settings.RATE_LIMIT_DEFAULT.split("/")[0])


def is_documented(response: Response) -> bool:
    """
    Check if an error has the keys that the API documentation names, with a text in each
    """
    error = response.json()
    return (
        error.keys() == ErrorDetail.model_fields.keys()
        and all(isinstance(value,
                           str) and value for value in error.values())
    )


@pytest.fixture
def broken_database(
    strict_client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Make every request for a session fail with an error that no handler knows
    """
    monkeypatch.setattr(sessionmanager, "_async_sessionmaker", None)


@pytest.mark.asyncio
async def test_every_error_has_the_documented_shape(
    client: AsyncClient,
    test_user: User,
    auth_headers: dict[str,
                       str],
):
    """
    A client reads the reason in the same place, whoever has refused the request
    """
    taken = {"email": test_user.email, "password": "ValidPass123"}

    for method, url, body, status in (
        ("GET", URL_ADMIN_STATS, None, 403),
        ("GET", "/v1/no-such-route", None, 404),
        ("GET", f"{URL_PROGRAMS}/no-such-program", None, 404),
        ("DELETE", URL_PROGRAMS, None, 405),
        ("POST", URL_USERS, taken, 409),
        ("POST", URL_CHANGE_PASSWORD, WRONG_PASSWORD, 422),
    ):
        response = await client.request(
            method,
            url,
            headers = auth_headers,
            json = body,
        )
        assert response.status_code == status
        assert is_documented(response)


@pytest.mark.asyncio
@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer made-up"}])
async def test_request_without_a_valid_token_gets_a_documented_error(
    client: AsyncClient,
    headers: dict[str,
                  str],
):
    """
    The framework refuses a missing token itself, before the app looks at the request
    """
    response = await client.get(URL_ME, headers = headers)

    assert response.status_code == 401
    assert is_documented(response)
    assert headers or response.headers["WWW-Authenticate"] == "Bearer"


@pytest.mark.asyncio
async def test_too_many_requests_get_a_documented_error(client: AsyncClient):
    """
    The limiter comes from a library, which would answer in a shape of its own
    """
    for _ in range(DEFAULT_LIMIT):
        await client.get(URL_HEALTH)
    response = await client.get(URL_HEALTH)

    assert response.status_code == 429
    assert is_documented(response)
    assert response.headers["X-RateLimit-Remaining"] == "0"
    assert int(response.headers["Retry-After"]) > 0


@pytest.mark.asyncio
async def test_unhandled_error_names_its_id_and_not_its_reason(
    strict_client: AsyncClient,
    broken_database: None,
):
    """
    The log has the reason next to the ID, so a visitor can report the one without the other
    """
    response = await strict_client.get(
        URL_PROGRAMS,
        headers = {CORRELATION_ID_HEADER: SENT_ID},
    )

    assert response.status_code == 500
    assert is_documented(response)
    assert response.headers[CORRELATION_ID_HEADER] == SENT_ID
    assert "DatabaseSessionManager" not in response.text


@pytest.mark.asyncio
async def test_unhandled_error_gets_an_id_if_none_was_sent(
    strict_client: AsyncClient,
    broken_database: None,
):
    """
    Two reports about the same page can still be told apart
    """
    first, second = [await strict_client.get(URL_PROGRAMS) for _ in range(2)]

    ids = [
        uuid.UUID(response.headers[CORRELATION_ID_HEADER])
        for response in (first, second)
    ]
    assert ids[0] != ids[1]


@pytest.mark.asyncio
@pytest.mark.parametrize("sent", [None, SENT_ID])
async def test_log_lines_of_a_request_have_the_id_of_its_answer(
    client: AsyncClient,
    sent: str | None,
):
    """
    The detailed health check has something to log, because the test has no database
    """
    headers: dict[str, Any] = {CORRELATION_ID_HEADER: sent} if sent else {}

    with capture_logs(processors = [merge_contextvars]) as lines:
        response = await client.get(URL_HEALTH_DETAILED, headers = headers)

    returned = response.headers[CORRELATION_ID_HEADER]
    assert returned == (sent or returned)
    assert {line["correlation_id"] for line in lines} == {returned}
    assert {line["method"] for line in lines} == {"GET"}
    assert {line["path"] for line in lines} == {URL_HEALTH_DETAILED}
