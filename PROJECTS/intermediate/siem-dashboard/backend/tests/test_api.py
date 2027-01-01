"""
©AngelaMos | 2026
test_api.py

Tests for the HTTP API and for the settings behind it

Most tests send a request through the whole application. A few need none:
settings that are unsafe or contradict each other have to be refused.
test_accounts.py covers what protects the accounts, and test_outages.py
what happens without a database.

Tests:
  Accounts - registration, sessions, deactivation, rate limits
  Failures - JSON errors, /health, unsafe or contradicting settings
  Bodies - what is not JSON, not known, or cannot be stored is refused
  Ingest - times, severity, reserved names, events that are refused
  Reading - search, pivot, overview, timeline, numbers that are too large
  Alerts - who took one, and when it was closed
  Rules - conditions, updates, and the dry run with its limits

Connects to:
  config.py - Settings, and the limits the tests compare with
  schemas/common.py - the base of every body and listing
  rule_ctrl.py - the dry run, its time limit and its lock
  dev.compose.yml - its public SECRET_KEY must not work in production
"""

import json
import tracemalloc
from datetime import datetime, timedelta, UTC
from itertools import pairwise
from pathlib import Path
from typing import Any

import pytest
import yaml
from mongoengine import get_db
from pydantic import ValidationError
from redis.exceptions import ConnectionError as RedisConnectionError
from werkzeug.test import TestResponse

from app.config import INSECURE_SECRET_KEY, Settings, settings
from app.controllers import auth_ctrl, rule_ctrl
from app.engine.correlation import CorrelationState
from app.extensions import get_redis
from app.models.Alert import Alert, AlertStatus
from app.models.CorrelationRule import CorrelationRule
from app.models.LogEvent import LogEvent, Severity, SourceType
from app.models.ScenarioRun import ScenarioRun
from app.models.User import User, UserRole
from app.schemas.rule import MAX_STEPS
from tests.conftest import PASSWORD, PASSWORD_HASH


UNKNOWN_ID = "0" * 24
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


def test_an_account_can_register_and_sign_in(client) -> None:
    account = {"username": "alice", "password": PASSWORD}
    registration = account | {"email": "alice@example.com"}
    assert client.post("/v1/auth/register", json = registration).status_code == 201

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


def test_the_address_of_mongodb_has_to_name_the_database(monkeypatch) -> None:
    monkeypatch.setenv("MONGO_DB", "siem")
    for address in ("mongodb://user:secret@host:27017", "mongodb://host/?tls=true"):
        with pytest.raises(ValidationError, match = "MONGO_URI") as refused:
            Settings(DEBUG = True, MONGO_URI = address)
        assert "MONGO_DB is not read" in str(refused.value)
        assert "secret" not in str(refused.value)

    connected = get_db().name
    assert settings.MONGO_URI.endswith(f"/{connected}")


BODIES = {
    "POST auth/register": {
        "username": "alice",
        "email": "alice@example.com",
        "password": PASSWORD
    },
    "POST auth/login": {
        "username": "admin",
        "password": PASSWORD
    },
    "PATCH auth/me": {
        "current_password": PASSWORD,
        "username": "renamed"
    },
    "PATCH admin/users/{user}/role": {
        "role": "admin"
    },
    "PATCH alerts/{alert}/status": {
        "status": "resolved",
        "notes": "the scanner"
    },
    "POST rules": RULE,
    "PATCH rules/{rule}": {
        "description": "Quiet for a day",
        "enabled": False
    },
    "POST rules/{rule}/test": {
        "hours": 1
    },
    "POST scenarios/start": {
        "filename": "phishing_c2.yml"
    },
    "PUT scenarios/{run}/speed": {
        "speed": 2
    },
}


@pytest.fixture(params = list(BODIES))
def request_with_body(request, client, sign_in, rule) -> tuple[Any, dict[str, Any]]:
    """
    A way to send each request that takes a body from a person, and a good body
    """
    session = sign_in("admin", UserRole.ADMIN)
    user = User.create_user("bob", "bob@example.com", PASSWORD_HASH)
    run = ScenarioRun.request("Test", "phishing_c2.yml")
    method, path = request.param.split()
    target = path.format(
        user = user.id,
        alert = store_alert().id,
        rule = rule().id,
        run = run.id,
    )

    def send(**body: Any) -> TestResponse:
        return client.open(  # type: ignore[no-any-return]
            f"/v1/{target}",
            method = method,
            headers = session,
            **body,
        )

    return send, BODIES[request.param]


def store_alert(**fields: Any) -> Alert:
    defaults = {"severity": "high", "rule_name": "rule", "title": "rule"}
    return Alert(rule_id = UNKNOWN_ID, **defaults | fields).save()


def test_a_body_that_is_not_json_changes_nothing(request_with_body) -> None:
    send, body = request_with_body
    broken = send(data = json.dumps(body)[:-1], content_type = "application/json")
    assert broken.status_code == 400
    assert broken.get_json()["message"].startswith("The body is not valid JSON: ")

    unlabelled = send(data = json.dumps(body))
    assert unlabelled.status_code == 415
    assert "Content-Type: application/json" in unlabelled.get_json()["message"]

    assert send(json = body).status_code in (200, 201)


def test_a_mistyped_name_in_a_body_is_not_ignored(request_with_body) -> None:
    send, body = request_with_body
    refused = send(json = body | {"enabeld": False})
    assert refused.status_code == 422
    [problem] = refused.get_json()["details"]
    assert problem["field"] == "enabeld"


def test_half_a_character_is_refused_in_every_text(request_with_body) -> None:
    send, body = request_with_body
    for name in (name for name, value in body.items() if isinstance(value, str)):
        refused = send(json = body | {name: f"{body[name]}\ud800"})
        assert refused.status_code == 422, name
        assert "not valid Unicode" in refused.text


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


@pytest.mark.parametrize("source_type", list(SourceType))
@pytest.mark.parametrize("event_type", [None, "ids_alert", "login_failure"])
def test_a_message_raises_the_severity_of_any_event(
    source_type: str,
    event_type: str | None,
    ingest,
) -> None:
    stored = ingest(
        source_type = source_type,
        event_type = event_type,
        message = "Ransomware note found",
    )
    assert stored["severity"] == "critical"


@pytest.mark.parametrize(
    ("signature",
     "severity"),
    [
        ("ET MALWARE Ransomware C2 Beacon",
         "critical"),
        ("ET ATTACK_RESPONSE Possible Reverse Shell",
         "high"),
        ("ET POLICY Suspicious inbound traffic",
         "medium"),
        ("ET POLICY Policy Violation",
         "medium"),
        ("ET INFO Something new",
         "medium"),
    ],
)
def test_a_signature_raises_the_severity_of_an_ids_alert_and_never_lowers_it(
    signature: str,
    severity: str,
    ingest,
) -> None:
    stored = ingest(
        source_type = "ids",
        event_type = "ids_alert",
        signature_name = signature,
    )
    assert stored["severity"] == severity


@pytest.mark.parametrize(
    ("event_type",
     "severity"),
    [
        ("privilege_escalation",
         "critical"),
        ("data_exfiltration",
         "critical"),
        ("reverse_shell",
         "high"),
        ("c2_communication",
         "high"),
        ("login_failure",
         "medium"),
        ("port_scan",
         "medium"),
        ("firewall_deny",
         "medium"),
        ("ids_alert",
         "medium"),
        ("login_success",
         "info"),
    ],
)
def test_an_event_type_has_a_severity_without_any_text(
    event_type: str,
    severity: str,
    ingest,
) -> None:
    assert ingest(source_type = "auth", event_type = event_type)["severity"] == severity


def test_a_field_nobody_knows_is_kept_with_the_event(ingest) -> None:
    stored = ingest(source_type = "auth", sorce_ip = "10.0.0.1")
    assert stored["raw"]["sorce_ip"] == "10.0.0.1"
    assert stored["source_ip"] is None


def test_an_event_that_is_not_json_is_refused(client) -> None:
    broken = client.post(
        "/v1/logs/ingest",
        data = '{"source_type": ',
        content_type = "application/json",
    )
    unlabelled = client.post("/v1/logs/ingest", data = '{"source_type": "auth"}')
    assert (broken.status_code, unlabelled.status_code) == (400, 415)
    assert LogEvent.objects.count() == 0


def test_a_log_source_may_send_more_requests_than_a_person(client, analyst) -> None:
    source = client.post("/v1/logs/ingest", json = {"source_type": "auth"})
    person = client.get("/v1/logs", headers = analyst)
    limits = [int(answer.headers["X-RateLimit-Limit"]) for answer in (source, person)]
    assert limits == [600, 200]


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


def test_every_event_type_that_exists_is_listed_once(client, analyst, ingest) -> None:
    for event_type in ("login_failure", "dns_query", "login_failure", "", None):
        ingest(source_type = "auth", event_type = event_type)

    answer = client.get("/v1/logs/event-types", headers = analyst).get_json()
    assert answer["event_types"] == ["dns_query", "login_failure"]
    assert answer["is_complete"]


@pytest.mark.parametrize(("limit", "is_complete"), [(2, False), (3, True)])
def test_a_list_of_event_types_that_was_cut_says_so(
    limit: int,
    is_complete: bool,
    client,
    analyst,
    ingest,
    monkeypatch,
) -> None:
    monkeypatch.setattr(settings, "EVENT_TYPES_MAX", limit)
    names = ["dns_query", "login_failure", "proxy_deny"]
    for name in reversed(names):
        ingest(source_type = "auth", event_type = name)

    answer = client.get("/v1/logs/event-types", headers = analyst).get_json()
    assert answer["event_types"] == names[: limit]
    assert answer["is_complete"] is is_complete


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


@pytest.mark.parametrize(
    "path",
    [
        "logs?page={}",
        "logs?per_page={}",
        "logs/search?q=x&page={}",
        "logs/pivot?ip=x&page={}",
        "alerts?page={}",
        "admin/users?page={}",
        "dashboard/timeline?hours={}",
        "dashboard/timeline?bucket_minutes={}",
        "dashboard/top-sources?limit={}",
    ],
)
@pytest.mark.parametrize("number", [0, -1, 10**13, 10**18, 10**30])
def test_a_number_in_an_address_has_limits(
    path: str,
    number: int,
    client,
    sign_in,
) -> None:
    session = sign_in("admin", UserRole.ADMIN)
    assert client.get(f"/v1/{path.format(1)}", headers = session).status_code == 200
    answer = client.get(f"/v1/{path.format(number)}", headers = session)
    assert answer.status_code == 422


def test_the_last_page_that_can_be_asked_for_is_an_answer(client, analyst) -> None:
    query = {"page": settings.MAX_PAGE, "per_page": settings.MAX_PAGE_SIZE}
    answer = client.get("/v1/logs", query_string = query, headers = analyst)
    assert answer.status_code == 200
    assert answer.get_json()["items"] == []


@pytest.mark.parametrize("path", ["/v1/alerts", "/v1/admin/users"])
def test_pages_do_not_repeat_or_drop_rows_with_equal_times(
    client,
    sign_in,
    path
) -> None:
    """
    Many rows can share a millisecond, the precision of dates in MongoDB
    """
    headers = sign_in("admin", UserRole.ADMIN)
    start = datetime.now(UTC) - timedelta(minutes = 1)
    for i in range(75):
        created = start + timedelta(seconds = i % 3)
        if path == "/v1/alerts":
            store_alert(created_at = created)
        else:
            User(
                username = f"person{i}",
                email = f"person{i}@example.com",
                password_hash = PASSWORD_HASH,
                created_at = created,
            ).save()

    seen = []
    page = 1
    while True:
        response = client.get(f"{path}?page={page}&per_page=5", headers = headers)
        assert response.status_code == 200
        data = response.get_json()
        seen.extend(row["id"] for row in data["items"])
        if page >= data["pages"]:
            break
        page += 1
    assert len(set(seen)) == len(seen) == data["total"]


def test_an_alert_says_who_took_it_and_when_it_was_closed(client, analyst) -> None:
    path = f"/v1/alerts/{store_alert().id}"

    def move_to(status: str) -> tuple[Any, Any, Any]:
        change = {"status": status}
        moved = client.patch(f"{path}/status", json = change, headers = analyst)
        assert moved.status_code == 200
        alert = client.get(path, headers = analyst).get_json()["alert"]
        return alert["acknowledged_by"], alert["acknowledged_at"], alert["resolved_at"]

    who, taken_at, closed_at = move_to("acknowledged")
    assert who == "analyst"
    assert taken_at is not None
    assert closed_at is None

    *taken, closed_at = move_to("resolved")
    assert taken == [who, taken_at]
    assert closed_at is not None

    assert move_to("false_positive") == (who, taken_at, closed_at)
    assert move_to("investigating") == (who, taken_at, None)
    assert move_to("new") == (None, None, None)


def test_an_alert_shows_the_newest_of_its_many_events(client, analyst) -> None:
    start = datetime.now(UTC) - timedelta(hours = 1)
    events = [
        LogEvent(source_type = "auth",
                 timestamp = start + timedelta(seconds = second)).save()
        for second in range(120)
    ]
    ids = [event.id for event in events]
    alert = store_alert(matched_event_ids = ids, matched_event_count = len(ids))

    detail = client.get(f"/v1/alerts/{alert.id}", headers = analyst).get_json()

    shown = [event["id"] for event in detail["matched_events"]]
    assert shown == [str(event_id) for event_id in reversed(ids[-100 :])]
    assert detail["alert"]["matched_event_count"] == 120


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


FAILURE = {"event_filter": {"event_type": "login_failure"}}
LOGIN = {"event_filter": {"event_type": "login_success"}}


@pytest.mark.parametrize(
    ("rule_type",
     "conditions",
     "events"),
    [
        (
            "threshold",
            {
                "threshold": 1,
                "window_seconds": 60
            },
            [(0,
              FAILURE),
             (100,
              FAILURE),
             (200,
              FAILURE)],
        ),
        (
            "sequence",
            {
                "steps": [FAILURE | {
                    "count": 3
                },
                          LOGIN],
                "window_seconds": 600
            },
            [(0,
              FAILURE),
             (1,
              FAILURE),
             (2,
              FAILURE),
             (404,
              LOGIN)],
        ),
        (
            "threshold",
            {
                "threshold": 2,
                "window_seconds": 60
            },
            [(0,
              FAILURE),
             (5_000,
              FAILURE),
             (10,
              FAILURE)],
        ),
    ],
    ids = [
        "a cooldown longer than the window",
        "a window longer than the cooldown",
        "events stored out of order",
    ],
)
def test_a_dry_run_raises_exactly_the_alert_the_engine_would(
    rule_type: str,
    conditions: dict[str,
                     Any],
    events: list[tuple[int,
                       Any]],
    client,
    analyst,
    rule,
) -> None:
    start = datetime.now(UTC) - timedelta(hours = 3)
    for second, kind in events:
        LogEvent(
            source_type = "auth",
            source_ip = "203.0.113.9",
            timestamp = start + timedelta(seconds = second),
            **kind["event_filter"],
        ).save()

    path = f"/v1/rules/{rule(rule_type, **conditions).id}/test"
    result = client.post(path, headers = analyst).get_json()
    assert result["events_evaluated"] == len(events)
    assert result["alerts_would_fire"] == 1


@pytest.mark.parametrize(
    "conditions",
    [
        {
            "event_filter": {
                "username": "\ud800"
            }
        },
        {
            "event_filter": {
                "user\0name": "root"
            }
        },
        {
            "event_filter": {
                "dest_port": 2**70
            }
        },
        {
            "tresholds": 5
        },
    ],
    ids = ["broken text",
           "null character",
           "number",
           "mistyped name"],
)
def test_conditions_nothing_could_be_done_with_are_refused(
    conditions: dict[str,
                     Any],
    client,
    analyst,
) -> None:
    rule = RULE | {"conditions": THRESHOLD | conditions}
    refused = client.post("/v1/rules", json = rule, headers = analyst)
    assert refused.status_code == 422
    assert CorrelationRule.objects.count() == 0


@pytest.mark.parametrize(
    ("second",
     "problem"),
    [
        ({
            "count": 9_999
        },
         None),
        ({
            "count": 10_000
        },
         "the counts add up to more than 10000"),
        ({
            "cuont": 5
        },
         "steps.1.cuont: "),
    ],
)
def test_the_steps_of_a_sequence_have_to_fit_into_a_window(
    second: dict[str,
                 int],
    problem: str | None,
    client,
    analyst,
) -> None:
    event_filter = {"event_filter": {"event_type": "login_failure"}}
    conditions = {
        "steps": [event_filter,
                  event_filter | second],
        "window_seconds": 60,
        "group_by": "source_ip",
    }
    rule = RULE | {"rule_type": "sequence", "conditions": conditions}
    answer = client.post("/v1/rules", json = rule, headers = analyst)
    if problem is None:
        assert answer.status_code == 201
    else:
        assert answer.status_code == 422
        assert problem in answer.get_json()["details"][0]["message"]


def test_a_sequence_cannot_have_more_steps_than_the_engine_can_remember(
    client,
    analyst,
) -> None:
    for number, status in ((MAX_STEPS, 201), (MAX_STEPS + 1, 422)):
        conditions = {
            "steps": [LOGIN] * number,
            "window_seconds": 60,
            "group_by": "source_ip",
        }
        rule = RULE | {"rule_type": "sequence", "conditions": conditions}
        answer = client.post("/v1/rules", json = rule, headers = analyst)
        assert answer.status_code == status
    [problem] = answer.get_json()["details"]
    assert f"steps: List should have at most {MAX_STEPS} items" in problem["message"]


def test_a_rule_has_a_name_that_fits_into_a_title(client, analyst) -> None:
    for length, status in ((100, 201), (101, 422)):
        rule = RULE | {"name": "x" * length}
        answer = client.post("/v1/rules", json = rule, headers = analyst)
        assert answer.status_code == status


def test_an_update_without_a_change_is_not_a_success(client, analyst, rule) -> None:
    path = f"/v1/rules/{rule().id}"
    for body in ({}, {"name": None}):
        answer = client.patch(path, json = body, headers = analyst)
        assert answer.status_code == 422
        assert answer.get_json()["message"] == "No fields to update"


@pytest.fixture
def dry_run(client, analyst, rule):
    """
    Test a rule that fires on every event, for groups named by the message
    """
    path = f"/v1/rules/{rule(threshold = 1, event_filter = {}, group_by = 'host').id}"

    def _dry_run() -> TestResponse:
        return client.post(f"{path}/test", headers = analyst)

    return _dry_run


def store_events(
    count: int,
    message: str = "",
    apart: timedelta = timedelta(seconds = 1),
) -> None:
    first = datetime.now(UTC) - count * apart
    get_db().log_events.insert_many(
        {
            "source_type": "generic",
            "timestamp": first + number * apart,
            "raw": {
                "host": f"host-{number}",
                "message": message
            },
        } for number in range(count)
    )


def test_a_dry_run_does_not_hold_on_to_the_events_it_has_read(
    dry_run,
    monkeypatch,
) -> None:
    size = 50_000
    monkeypatch.setattr("app.models.LogEvent.WALK_BATCH", 10, raising = False)
    store_events(count = 400, message = "x" * size)

    tracemalloc.start()
    result = dry_run().get_json()
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert result["events_evaluated"] == 400
    assert peak < 100 * size


def test_a_dry_run_forgets_groups_that_are_over(dry_run, monkeypatch) -> None:
    groups = []

    class Watched(CorrelationState):
        def record(self, *args: Any) -> None:
            super().record(*args)
            groups.append(len(self._groups))

    monkeypatch.setattr(rule_ctrl, "CorrelationState", Watched)
    store_events(count = 5, apart = timedelta(hours = 1))
    assert dry_run().get_json()["alerts_would_fire"] == 5
    assert groups == [1] * 5


def test_a_dry_run_that_takes_too_long_says_how_far_it_got(
    dry_run,
    monkeypatch,
) -> None:
    store_events(count = 3)
    assert dry_run().get_json()["is_complete"]

    monkeypatch.setattr(settings, "RULE_TEST_SECONDS", 0)
    stopped = dry_run()
    assert stopped.status_code == 200
    assert not stopped.get_json()["is_complete"]
    assert stopped.get_json()["events_evaluated"] == 0


def test_a_dry_run_counts_all_alerts_and_lists_the_first(dry_run, monkeypatch) -> None:
    monkeypatch.setattr(settings, "RULE_TEST_MAX_ALERTS", 2)
    store_events(count = 5)
    result = dry_run().get_json()
    assert result["alerts_would_fire"] == 5
    assert [alert["group_value"] for alert in result["alerts"]] == ["host-0", "host-1"]


def test_one_dry_run_at_a_time_also_after_one_has_failed(dry_run, monkeypatch) -> None:
    with rule_ctrl.replay_lock:
        refused = dry_run()
    assert refused.status_code == 409
    assert "being tested" in refused.get_json()["message"]

    store_events(count = 1)
    with monkeypatch.context() as failure:
        failure.setattr(rule_ctrl, "evaluate_rule", lambda *_: 1 / 0)
        assert dry_run().status_code == 500
    assert dry_run().status_code == 200
