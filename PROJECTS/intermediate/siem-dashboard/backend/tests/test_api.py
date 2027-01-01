"""
©AngelaMos | 2026
test_api.py

Tests for the HTTP API and for the settings behind it

Most tests send a request through the whole application. A few need none:
every wait for a database has to end, and settings that are unsafe or
contradict each other have to be refused.

Tests:
  Accounts - registration, sessions, deactivation, rate limits
  Failures - JSON errors, /health, databases that hang, unsafe SECRET_KEYs
  Ingest - times, severity, reserved names, events that are refused
  Reading - search, pivot, overview, timeline
  Rules - conditions, updates, and the dry run

Connects to:
  config.py - Settings, and the limits the tests compare with
  extensions.py, rate_limiting.py - the two Redis clients and their limits
  dev.compose.yml - its public SECRET_KEY must not work in production
"""

import json
import socket
from datetime import datetime, timedelta, UTC
from itertools import pairwise
from pathlib import Path
from typing import Any

import pytest
import redis
import yaml
from mongoengine import get_db
from pydantic import ValidationError
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import TimeoutError as RedisTimeoutError
from werkzeug.test import TestResponse

from app.config import INSECURE_SECRET_KEY, Settings, settings
from app.controllers import auth_ctrl
from app.core.rate_limiting import limiter
from app.extensions import get_redis, redis_options
from app.models.Alert import Alert, AlertStatus
from app.models.CorrelationRule import CorrelationRule
from app.models.LogEvent import LogEvent, Severity
from app.models.User import User, UserRole
from tests.conftest import PASSWORD


UNKNOWN_ID = "0" * 24


def test_an_account_can_register_and_sign_in(client) -> None:
    account = {"username": "alice", "email": "alice@example.com", "password": PASSWORD}
    assert client.post("/v1/auth/register", json = account).status_code == 201

    token = client.post("/v1/auth/login", json = account).get_json()["access_token"]
    me = client.get("/v1/auth/me", headers = {"Authorization": f"Bearer {token}"})
    assert me.get_json()["username"] == "alice"


def test_a_token_in_the_address_is_not_accepted(client, analyst) -> None:
    token = analyst["Authorization"].removeprefix("Bearer ")
    assert client.get(f"/v1/logs?token={token}").status_code == 401


def test_a_deactivated_user_is_locked_out_at_once(client, sign_in) -> None:
    admin = sign_in("admin", UserRole.ADMIN)
    analyst = sign_in("analyst")
    user = User.find_by_username("analyst")
    assert client.get("/v1/logs", headers = analyst).status_code == 200

    client.post(f"/v1/admin/users/{user.id}/deactivate", headers = admin)
    assert client.get("/v1/logs", headers = analyst).status_code == 401


def test_a_deactivated_admin_cannot_switch_themselves_back_on(client, sign_in) -> None:
    headers = sign_in("admin", UserRole.ADMIN)
    user = User.find_by_username("admin")
    user.deactivate()

    path = f"/v1/admin/users/{user.id}/activate"
    assert client.post(path, headers = headers).status_code == 401
    assert not User.find_by_username("admin").is_active


def test_a_wrong_current_password_is_not_an_expired_session(client, analyst) -> None:
    change = {"current_password": "wrong", "username": "someone"}
    response = client.patch("/v1/auth/me", json = change, headers = analyst)
    assert response.status_code == 403
    assert response.get_json()["message"] == "Current password is incorrect"


def test_two_registrations_at_once_leave_one_account(client, monkeypatch) -> None:
    monkeypatch.setattr(User, "username_exists", lambda _: False)
    monkeypatch.setattr(User, "email_exists", lambda _: False)
    account = {"username": "bob", "email": "bob@example.com", "password": PASSWORD}
    codes = [
        client.post("/v1/auth/register",
                    json = account).status_code for _ in range(2)
    ]
    assert codes == [201, 409]


def test_clients_behind_the_proxy_have_separate_rate_limits(client) -> None:
    def log_in(address: str) -> TestResponse:
        return client.post(  # type: ignore[no-any-return]
            "/v1/auth/login",
            json = {
                "username": "nobody",
                "password": "wrong"
            },
            headers = {
                "X-Forwarded-For": address
            },
        )

    refused = [log_in("203.0.113.1") for _ in range(11)][-1]
    assert refused.status_code == 429
    assert log_in("203.0.113.2").status_code == 401
    assert log_in("9.9.9.9, 203.0.113.1").status_code == 429

    wait = refused.get_json()["retry_after"]
    assert 0 < wait <= 61
    assert abs(wait - int(refused.headers["Retry-After"])) <= 1


def test_a_crash_never_logs_the_password(client, monkeypatch, capsys) -> None:
    def crash(_: str) -> None:
        raise RuntimeError("database went away")

    monkeypatch.setattr(auth_ctrl.User, "find_by_username", crash)
    response = client.post(
        "/v1/auth/login",
        json = {
            "username": "alice",
            "password": "do-not-print-me"
        },
    )
    assert response.status_code == 500

    printed = "".join(capsys.readouterr())
    assert "database went away" in printed
    assert "do-not-print-me" not in printed


def test_errors_are_json(client, analyst) -> None:
    missing = client.get("/v1/nothing")
    assert (missing.status_code, missing.get_json()["error"]) == (404, "NotFound")

    huge = client.post("/v1/logs/ingest", json = {"message": "x" * 100_000})
    assert huge.status_code == 413
    assert huge.get_json()["error"] == "RequestEntityTooLarge"


@pytest.mark.parametrize(
    "path",
    [
        "logs/{}",
        "alerts/{}",
        "rules/{}",
    ],
)
@pytest.mark.parametrize("record", [UNKNOWN_ID, "not-an-id"])
def test_an_unknown_record_is_not_found(
    path: str,
    record: str,
    client,
    analyst,
) -> None:
    response = client.get("/v1/" + path.format(record), headers = analyst)
    assert response.status_code == 404


def test_health_reports_a_database_that_is_down(client, monkeypatch) -> None:
    assert client.get("/health").status_code == 200

    def refuse() -> None:
        raise RedisConnectionError("gone")

    monkeypatch.setattr(get_redis(), "ping", refuse)
    response = client.get("/health")
    assert response.status_code == 503
    assert response.get_json() == {"mongo": True, "redis": False}


def test_no_request_waits_for_a_database_without_end() -> None:
    limit = settings.DATABASE_TIMEOUT_SECONDS
    mongo = get_db().client.options
    assert (mongo.server_selection_timeout,
            mongo.timeout) == (
                limit,
                settings.MONGO_QUERY_SECONDS,
            )
    for user in (get_redis(), limiter.storage.storage):
        waits = user.connection_pool.connection_kwargs
        assert waits["socket_connect_timeout"] == waits["socket_timeout"] == limit


def test_a_redis_that_hangs_is_asked_once_and_given_up_on(monkeypatch) -> None:
    monkeypatch.setattr(settings, "DATABASE_TIMEOUT_SECONDS", 0.2)
    with socket.create_server(("127.0.0.1", 0)) as silent:
        address, port = silent.getsockname()
        client = redis.from_url(f"redis://{address}:{port}", **redis_options())
        with pytest.raises(RedisTimeoutError):
            client.ping()

        silent.setblocking(False)
        silent.accept()[0].close()
        with pytest.raises(BlockingIOError):
            silent.accept()


@pytest.mark.parametrize("setting", ["STREAM_BLOCK_MS", "SSE_BLOCK_MS"])
def test_a_quiet_stream_has_to_end_before_it_looks_broken(setting: str) -> None:
    limit = int(settings.DATABASE_TIMEOUT_SECONDS * 1000)
    Settings(DEBUG = True, **{setting: limit - 1})
    with pytest.raises(ValidationError, match = "DATABASE_TIMEOUT_SECONDS"):
        Settings(DEBUG = True, **{setting: limit})


def test_production_refuses_the_key_of_the_development_stack() -> None:
    compose = Path(__file__).parents[2] / "dev.compose.yml"
    if not compose.exists():
        pytest.skip("only the backend is mounted here")
    environment = yaml.safe_load(compose.read_text())["x-backend"]["environment"]
    _, _, key = environment["SECRET_KEY"].removesuffix("}").partition(":-")
    with pytest.raises(ValidationError, match = "SECRET_KEY"):
        Settings(SECRET_KEY = key, DEBUG = False)


@pytest.mark.parametrize(
    "key",
    [INSECURE_SECRET_KEY,
     "change-me-to-anything" * 3,
     "short"]
)
def test_production_refuses_a_key_that_is_public_or_short(key: str) -> None:
    with pytest.raises(ValidationError, match = "SECRET_KEY"):
        Settings(SECRET_KEY = key, DEBUG = False)
    Settings(SECRET_KEY = key, DEBUG = True)


@pytest.mark.parametrize(
    "timestamp",
    [
        "2026-01-02T03:04:05Z",
        "2026-01-02T05:04:05+02:00",
        "2026-01-02T03:04:05",
        1767323045
    ],
)
def test_a_source_can_send_its_own_time(timestamp: Any, ingest) -> None:
    stored = ingest(source_type = "auth", timestamp = timestamp)
    assert stored["timestamp"] == "2026-01-02T03:04:05+00:00"


def test_an_event_from_the_future_is_dated_now(ingest) -> None:
    stored = ingest(source_type = "auth", timestamp = "2199-01-01T00:00:00Z")
    age = datetime.now(UTC) - datetime.fromisoformat(stored["timestamp"])
    assert timedelta(0) <= age < timedelta(minutes = 1)
    assert stored["raw"]["timestamp"] == "2199-01-01T00:00:00+00:00"


def test_an_unknown_source_is_kept_as_generic(ingest) -> None:
    stored = ingest(source_type = "toaster", message = "bread is ready")
    assert stored["source_type"] == "generic"
    assert stored["raw"]["source_type"] == "toaster"


def test_mitre_fields_and_metadata_are_stored(ingest) -> None:
    stored = ingest(
        source_type = "ids",
        mitre_tactic = "discovery",
        mitre_technique = "T1046",
        metadata = {"sensor": "dmz-1"},
    )
    assert stored["mitre_tactic"] == "discovery"
    assert stored["mitre_technique"] == "T1046"
    assert stored["metadata"] == {"sensor": "dmz-1"}


def test_a_message_raises_the_severity_of_any_source_type(ingest) -> None:
    for source_type in ("endpoint", "proxy", "dns", "generic"):
        stored = ingest(source_type = source_type, message = "Ransomware note found")
        assert stored["severity"] == "critical", source_type


@pytest.mark.parametrize(
    "event",
    [
        {
            "source_type": "auth",
            "username": "x" * 300
        },
        {
            "source_type": "auth",
            "source_port": 70_000
        },
        {
            "source_type": "auth",
            "$where": "1"
        },
        {
            "source_type": "auth",
            "nested": [{
                "$ref": "users",
                "$id": "1"
            }]
        },
        {
            "source_type": "auth",
            "count": 2**70
        },
        {
            "source_type": "auth",
            "note": "\ud800"
        },
        {
            "source_type": "auth",
            "nested": [{
                "\udfff": 1
            }]
        },
        {
            "source_type": "auth",
            "timestamp": "0001-01-01T00:00:00+05:00"
        },
        {
            "source_type": "auth",
            "nested": json.loads("[" * 5_000 + "]" * 5_000)
        },
        {
            "source_type": "auth",
            "nested": [{
                "ratio": float("inf")
            }]
        },
        {
            "source_type": "auth",
            "ratio": float("nan")
        },
        {},
    ],
    ids = [
        "long text",
        "port",
        "operator",
        "reference",
        "number",
        "broken text",
        "broken name",
        "time",
        "nesting",
        "infinity",
        "not a number",
        "empty"
    ],
)
def test_an_event_that_cannot_be_stored_is_refused(event: Any, client) -> None:
    assert client.post("/v1/logs/ingest", json = event).status_code == 422
    assert LogEvent.objects.count() == 0


@pytest.mark.parametrize(
    "content",
    [
        {
            "_cls": "NoSuchDocument"
        },
        {
            "_cls": "User",
            "username": "ghost"
        },
        {
            "nested": [{
                "_cls": "User"
            }]
        },
        {
            "_ref": "x",
            "_cls": "User"
        },
    ],
)
def test_names_our_database_library_reserves_are_only_data(
    content: dict[str,
                  Any],
    client,
    analyst,
    ingest,
) -> None:
    event = ingest(source_type = "generic", metadata = content, extra = content)

    listed = client.get("/v1/logs", headers = analyst)
    detail = client.get(f"/v1/logs/{event['id']}", headers = analyst).get_json()

    assert listed.status_code == 200
    assert detail["metadata"] == detail["raw"]["extra"] == content


@pytest.mark.parametrize(
    ("stored",
     "shown"),
    [
        (float("inf"),
         "inf"),
        ({
            "$ref": "users",
            "$id": "1"
        },
         {
             "$ref": "users",
             "$id": "1"
         }),
    ],
)
def test_what_an_older_version_stored_does_not_break_the_list(
    stored: Any,
    shown: Any,
    client,
    analyst,
    ingest,
) -> None:
    ingest(source_type = "generic")
    LogEvent.objects.update(metadata = {"values": [stored]})

    answer = client.get("/v1/logs", headers = analyst).text

    [event] = json.loads(answer, parse_constant = pytest.fail)["items"]
    assert event["metadata"] == {"values": [shown]}


@pytest.mark.parametrize("text", ["CORP\\jsmith", "svc (backup)", "a.b"])
def test_search_takes_text_literally(text: str, client, analyst, ingest) -> None:
    ingest(source_type = "auth", username = text)
    ingest(source_type = "auth", username = "axb")
    response = client.get(
        "/v1/logs/search",
        query_string = {"q": text},
        headers = analyst
    )
    assert [item["username"] for item in response.get_json()["items"]] == [text]


def test_a_pivot_finds_what_events_share_one_page_at_a_time(
    client,
    analyst,
    ingest,
) -> None:
    for hostname in ("dc1", "dc1", "dc1", "web1"):
        ingest(source_type = "auth", username = "alice", hostname = hostname)

    def pivot(**query: Any) -> TestResponse:
        return client.get(  # type: ignore[no-any-return]
            "/v1/logs/pivot",
            query_string = query,
            headers = analyst,
        )

    page = pivot(username = "alice", hostname = "dc1", per_page = 2).get_json()
    assert (len(page["items"]), page["total"], page["pages"]) == (2, 3, 2)
    assert pivot(username = "alice").get_json()["total"] == 4
    assert pivot().status_code == 422


def test_the_overview_counts_the_alerts_that_need_somebody(client, analyst) -> None:
    for status, severity in [
        (AlertStatus.NEW,
         Severity.CRITICAL),
        (AlertStatus.INVESTIGATING,
         Severity.CRITICAL),
        (AlertStatus.ACKNOWLEDGED,
         Severity.HIGH),
        (AlertStatus.RESOLVED,
         Severity.CRITICAL),
        (AlertStatus.FALSE_POSITIVE,
         Severity.LOW),
    ]:
        Alert(
            rule_id = UNKNOWN_ID,
            rule_name = "rule",
            title = "rule",
            status = status,
            severity = severity,
        ).save()

    overview = client.get("/v1/dashboard", headers = analyst).get_json()

    assert overview["total_alerts"] == 5
    assert overview["open_alerts"] == 3
    assert overview["critical_alerts"] == 2


def test_severities_come_in_order(client, analyst) -> None:
    for severity in (Severity.INFO, Severity.LOW, Severity.CRITICAL, Severity.HIGH):
        LogEvent(source_type = "auth", severity = severity).save()

    breakdown = client.get("/v1/dashboard", headers = analyst).get_json()

    assert [group["severity"] for group in breakdown["severity_breakdown"]] == [
        "critical",
        "high",
        "low",
        "info",
    ]


def test_the_timeline_shows_quiet_periods_as_zero(client, analyst, ingest) -> None:
    ingest(source_type = "auth")
    query = {"hours": 2, "bucket_minutes": 15}
    buckets = client.get(
        "/v1/dashboard/timeline",
        query_string = query,
        headers = analyst,
    ).get_json()

    assert len(buckets) in (8, 9)
    assert sum(bucket["count"] for bucket in buckets) == 1
    assert buckets[-1]["count"] == 1
    starts = [datetime.fromisoformat(bucket["bucket"]) for bucket in buckets]
    gaps = {later - earlier for earlier, later in pairwise(starts)}
    assert gaps == {timedelta(minutes = 15)}


@pytest.mark.parametrize(
    "query",
    [{
        "hours": 100_000
    },
     {
         "hours": settings.TIMELINE_MAX_HOURS,
         "bucket_minutes": 1
     }],
)
def test_a_timeline_has_a_maximum_size(query: Any, client, analyst) -> None:
    response = client.get(
        "/v1/dashboard/timeline",
        query_string = query,
        headers = analyst,
    )
    assert response.status_code == 422


THRESHOLD = {
    "event_filter": {
        "event_type": "login_failure"
    },
    "threshold": 5,
    "window_seconds": 60,
    "group_by": "source_ip",
}
RULE = {
    "name": "Five failures",
    "rule_type": "threshold",
    "severity": "high",
    "mitre_technique": "T1110",
    "conditions": THRESHOLD,
}


def test_numbers_in_a_rule_are_stored_as_numbers(client, analyst) -> None:
    conditions = THRESHOLD | {"threshold": "5", "window_seconds": "60"}
    created = client.post(
        "/v1/rules",
        json = RULE | {"conditions": conditions},
        headers = analyst,
    )
    assert created.status_code == 201
    assert created.get_json()["conditions"] == THRESHOLD

    path = f"/v1/rules/{created.get_json()['id']}"
    updated = client.patch(path, json = {"conditions": conditions}, headers = analyst)
    assert updated.get_json()["conditions"] == THRESHOLD


def test_a_reserved_name_in_a_rule_does_not_stop_the_engine(client, analyst) -> None:
    conditions = THRESHOLD | {"event_filter": {"_cls": "NoSuchDocument"}}
    rule = RULE | {"conditions": conditions}
    assert client.post("/v1/rules", json = rule, headers = analyst).status_code == 201

    [stored] = CorrelationRule.get_enabled_rules()
    assert stored.conditions == conditions
    assert client.get("/v1/rules", headers = analyst).status_code == 200


def test_an_update_checks_conditions_like_a_new_rule(client, analyst) -> None:
    created = client.post("/v1/rules", json = RULE, headers = analyst).get_json()
    response = client.patch(
        f"/v1/rules/{created['id']}",
        json = {"conditions": {
            "threshold": 0
        }},
        headers = analyst,
    )
    assert response.status_code == 422
    assert "threshold" in response.get_json()["message"]


def test_a_refused_rule_says_what_is_wrong_in_plain_words(client, analyst) -> None:
    conditions = THRESHOLD | {"event_filter": {"username": ""}, "threshold": 0}
    response = client.post(
        "/v1/rules",
        json = RULE | {"conditions": conditions},
        headers = analyst,
    )
    assert response.status_code == 422
    (problem,
     ) = response.get_json()["details"]
    assert problem["message"].startswith("event_filter: no value given for username; ")
    assert "Value error" not in response.text


@pytest.mark.parametrize(
    "conditions",
    [
        THRESHOLD | {
            "event_filter": {
                "$where": "1"
            }
        },
        THRESHOLD | {
            "group_by": "$id"
        },
    ],
)
def test_a_rule_cannot_use_a_name_the_database_reserves(
    conditions: dict[str,
                     Any],
    client,
    analyst,
) -> None:
    rule = RULE | {"conditions": conditions}
    response = client.post("/v1/rules", json = rule, headers = analyst)
    assert response.status_code == 422
    assert "starts with $, which is reserved" in response.text
    assert CorrelationRule.objects.count() == 0


def test_an_update_can_clear_optional_fields_only(client, analyst) -> None:
    created = client.post("/v1/rules", json = RULE, headers = analyst).get_json()
    updated = client.patch(
        f"/v1/rules/{created['id']}",
        json = {
            "mitre_technique": None,
            "name": None
        },
        headers = analyst,
    ).get_json()
    assert updated["mitre_technique"] is None
    assert updated["name"] == RULE["name"]


def test_two_rules_cannot_share_a_name(client, analyst) -> None:
    codes = [
        client.post("/v1/rules",
                    json = RULE,
                    headers = analyst).status_code for _ in range(2)
    ]
    assert codes == [201, 409]


def test_a_dry_run_works_in_the_time_of_the_events(client, analyst, ingest) -> None:
    created = client.post("/v1/rules", json = RULE, headers = analyst).get_json()

    def alerts() -> int:
        return client.post(
            f"/v1/rules/{created['id']}/test",
            json = {
                "hours": 24
            },
            headers = analyst,
        ).get_json()["alerts_would_fire"]

    start = datetime.now(UTC) - timedelta(hours = 5)
    failure = {
        "source_type": "auth",
        "event_type": "login_failure",
        "source_ip": "10.0.0.1"
    }
    for minute in range(10):
        ingest(**failure, timestamp = (start + timedelta(minutes = minute)).isoformat())
    assert alerts() == 0

    for second in range(5):
        moment = start + timedelta(hours = 1, seconds = second)
        ingest(**failure, timestamp = moment.isoformat())
    assert alerts() == 1
