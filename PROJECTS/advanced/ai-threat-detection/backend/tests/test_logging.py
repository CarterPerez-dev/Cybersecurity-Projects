"""
©AngelaMos | 2026
test_logging.py

Tests that every scored request leaves one JSON line on
stdout, at the level LOG_LEVEL asks for

Logging is set up the way the containers do it: uvicorn loads
app.factory:create_app with its own logging configuration,
which leaves application loggers without a handler. Checks
the fields of a LOW event, that a higher LOG_LEVEL silences
it, that credentials in the query string and the referer are
masked, that long ones are cut, that a line break in a request
cannot forge a second log line, and that vigil train reports
its progress

Connects to:
  app/factory             - create_app
  core/alerts/dispatcher  - AlertDispatcher
  core/log_config         - configure_logging
  core/redaction          - MAX_LOGGED_CHARS
  cli/main                - train command
"""

import json
import logging
from datetime import UTC, datetime
from unittest import mock

import fakeredis.aioredis
import pytest
import uvicorn
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from typer.testing import CliRunner

from app.config import settings
from app.core.alerts.dispatcher import AlertDispatcher
from app.core.detection.rules import RuleEngine
from app.core.ingestion.parsers import ParsedLogEntry
from app.core.ingestion.pipeline import ScoredRequest
from app.core.redaction import MAX_LOGGED_CHARS
from cli.main import app as cli


def _scored(
    query_string: str = "",
    referer: str = "",
    user_agent: str = "curl/8.11.1",
) -> ScoredRequest:
    """
    A request scored by the rules alone
    """
    entry = ParsedLogEntry(
        ip = "203.0.113.9",
        timestamp = datetime(2026,
                             12,
                             22,
                             tzinfo = UTC),
        method = "GET",
        path = "/search",
        query_string = query_string,
        status_code = 200,
        response_size = 512,
        referer = referer,
        user_agent = user_agent,
        raw_line = "",
    )
    rules = RuleEngine().score_request({}, entry)
    return ScoredRequest(
        entry = entry,
        features = {},
        feature_vector = [0.0] * 35,
        geo = None,
        rule_result = rules,
        final_score = rules.threat_score,
    )


async def _logged(
    scored: ScoredRequest,
    level: str,
    db_engine: AsyncEngine,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> list[dict[str,
               object]]:
    """
    Start the app as the Dockerfiles do, dispatch one event, and return the
    threat events found on stdout
    """
    monkeypatch.setattr(settings, "log_level", level)
    uvicorn.Config("app.factory:create_app", factory = True).load()
    dispatcher = AlertDispatcher(
        fakeredis.aioredis.FakeRedis(decode_responses = True),
        async_sessionmaker(db_engine,
                           class_ = AsyncSession),
    )
    await dispatcher.dispatch(scored)
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    return [line for line in lines if line["message"] == "threat_event"]


async def test_low_event_is_logged_as_json(
    db_engine: AsyncEngine,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """
    A LOW event, which is stored nowhere, can be found in the log
    """
    events = await _logged(_scored("q=shoes"), "INFO", db_engine, monkeypatch, capsys)

    assert len(events) == 1
    event = events[0]
    assert event["level"] == "INFO"
    assert event["severity"] == "LOW"
    assert event["score"] == 0.0
    assert event["ip"] == "203.0.113.9"
    assert event["method"] == "GET"
    assert event["path"] == "/search"
    assert event["query"] == "q=shoes"
    assert event["rules"] == []


async def test_log_level_is_honored(
    db_engine: AsyncEngine,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """
    LOG_LEVEL=WARNING silences ordinary events
    """
    quiet = await _logged(_scored("q=shoes"), "WARNING", db_engine, monkeypatch, capsys)
    normal = await _logged(_scored("q=shoes"), "INFO", db_engine, monkeypatch, capsys)

    assert quiet == []
    assert len(normal) == 1


@pytest.mark.parametrize(
    ("query",
     "logged"),
    [
        ("token=abc&q=shoes",
         "token=***&q=shoes"),
        ("q=1&access_token=abc",
         "q=1&access_token=***"),
        ("accessToken=abc",
         "accessToken=***"),
        ("user=bob&password=hunter2",
         "user=bob&password=***"),
        ("pass%77ord=hunter2",
         "pass%77ord=***"),
        ("code=4%2F0Ab&state=x",
         "code=***&state=x"),
        ("key=AIzaSy",
         "key=***"),
        ("user=admin&pass=hunter2",
         "user=admin&pass=***"),
        (
            "user_pass=hunter2&pw=hunter2&pass1=hunter2",
            "user_pass=***&pw=***&pass1=***"
        ),
        (
            "passphrase=x&passcode=1234&password_confirmation=x",
            "passphrase=***&passcode=***&password_confirmation=***"
        ),
        ("user[password]=hunter2&tokens[]=abc",
         "user[password]=***&tokens[]=***"),
        (
            "PHPSESSID=8f3a&jsessionid=8f3a&sessid=ab12",
            "PHPSESSID=***&jsessionid=***&sessid=***"
        ),
        (
            "auth_key=abc&private_key=abc&secretKey=abc",
            "auth_key=***&private_key=***&secretKey=***"
        ),
        (
            "otp_code=123456&reset_code=9&verificationCode=7",
            "otp_code=***&reset_code=***&verificationCode=***"
        ),
        (
            "subscription-key=abc&oauth_verifier=abc&SAMLResponse=PHNh",
            "subscription-key=***&oauth_verifier=***&SAMLResponse=***"
        ),
        (
            "keyword=shoes&country_code=US&sort_key=name",
            "keyword=shoes&country_code=US&sort_key=name"
        ),
        (
            "author=bob&session_type=yoga&secretary=eve&page1=2",
            "author=bob&session_type=yoga&secretary=eve&page1=2"
        ),
        ("flag&q=a=b",
         "flag&q=a=b"),
    ],
)
async def test_credentials_are_masked(
    query: str,
    logged: str,
    db_engine: AsyncEngine,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """
    Values of credential parameters never reach the log
    """
    events = await _logged(_scored(query), "INFO", db_engine, monkeypatch, capsys)

    assert [event["query"] for event in events] == [logged]


async def test_credentials_in_the_referer_are_masked(
    db_engine: AsyncEngine,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """
    The page a visitor comes from can have a token in its address
    """
    scored = _scored(referer = "https://example.org/reset?token=abc&page=2")
    [event] = await _logged(scored, "INFO", db_engine, monkeypatch, capsys)

    assert event["referer"] == "https://example.org/reset?token=***&page=2"


@pytest.mark.parametrize(
    ("part",
     "field"),
    [
        ("query_string",
         "query"),
        ("referer",
         "referer"),
    ],
)
async def test_long_values_are_cut(
    part: str,
    field: str,
    db_engine: AsyncEngine,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """
    The log holds the start of a long query string or referer
    """
    scored = _scored(**{part: "x" * 2 * MAX_LOGGED_CHARS})
    [event] = await _logged(scored, "INFO", db_engine, monkeypatch, capsys)

    assert event[field] == "x" * MAX_LOGGED_CHARS


async def test_request_text_cannot_forge_a_log_line(
    db_engine: AsyncEngine,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """
    A line break inside a logged value stays inside its JSON string
    """
    forged = 'x\n{"message": "threat_event", "severity": "HIGH"}'
    events = await _logged(
        _scored(user_agent = forged),
        "INFO",
        db_engine,
        monkeypatch,
        capsys
    )

    assert [event["severity"] for event in events] == ["LOW"]
    assert events[0]["user_agent"] == forged


def test_train_command_reports_progress(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    vigil train runs in its own process and has to configure logging itself
    """
    monkeypatch.setattr(settings, "log_level", "INFO")
    outcome = mock.Mock(ensemble_metrics = None, passed_gates = True, ae_metrics = {})
    with (
            mock.patch("ml.orchestrator.TrainingOrchestrator") as orchestrator,
            mock.patch("cli.main._write_metadata"),
    ):
        orchestrator.return_value.run.return_value = outcome
        result = CliRunner().invoke(
            cli,
            ["train",
             "--synthetic-normal",
             "5",
             "--synthetic-attack",
             "6"],
        )

    assert result.exit_code == 0
    records = [
        json.loads(line) for line in result.output.splitlines() if line.startswith("{")
    ]
    assert any(record["logger"] == "ml.synthetic" for record in records)


def test_unknown_log_level_is_refused() -> None:
    """
    A typo in LOG_LEVEL stops the program instead of hiding its log
    """
    from app.core.log_config import configure_logging

    with pytest.raises(ValueError, match = "Unknown level"):
        configure_logging("LOUD")
    assert logging.getLogger("app").level == logging.NOTSET
