"""
©AngelaMos | 2026
test_api.py

Tests the FastAPI REST endpoints for health, threats, stats,
and model management using an in-memory database

Checks that all routes in the OpenAPI schema but the probes
ask for the API key, and only answer if they were asked for
under a name of the backend. The probes answer to every name.
Validates /health returns status, uptime, and pipeline flag.
Tests /threats: empty list returns zero total, random UUID
returns 404, seeded event is fetchable by ID with its score,
severity, and rules, severity filter returns only matching
items and refuses unknown severities, the source address
finds every client whose address begins with it, the address
itself first, and is refused if no address begins with it, and
events are filtered
and sorted by the time of the request.
Tests /stats returns zeroed counts on empty window, counts
exactly the range it was asked for, and refuses others.
Tests /models/status returns detection_mode and the models
in use, and POST /models/retrain returns 202
with a 32-char job ID, 409 for the second of two calls, or 503
if no job can start. The job itself is replaced here,
test_retrain runs it

Connects to:
  api/health     - liveness endpoint
  api/threats    - list of threats, and one by ID
  api/stats      - statistics endpoint
  api/models_api - model status and retrain
"""

import asyncio
import uuid
from datetime import UTC, datetime, timedelta

import fakeredis
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import models_api
from app.config import settings
from app.factory import create_app
from app.models.model_metadata import ModelMetadata
from app.models.threat_event import ThreatEvent


API_KEY = "a-real-secret"
OPEN_PATHS = {"/health", "/ready"}
CLIENTS = (
    "203.0.113.1",
    "203.0.113.17",
    "::ffff:198.51.100.2",
    "2001:db8::7",
    "2001:db8:0:1::7",
    "2001:0DB8::9",
    "unix:",
)


def _event(age: timedelta = timedelta(), **fields: object) -> ThreatEvent:
    """
    Attack that was sent some time ago and is being stored now
    """
    now = datetime.now(UTC)
    defaults: dict[str,
                   object] = {
                       "id": uuid.uuid4(),
                       "created_at": now,
                       "requested_at": now - age,
                       "source_ip": "10.0.0.1",
                       "request_method": "GET",
                       "request_path": "/admin",
                       "status_code": 200,
                       "response_size": 512,
                       "user_agent": "TestBot/1.0",
                       "threat_score": 0.85,
                       "severity": "HIGH",
                       "component_scores": {
                           "SQL_INJECTION": 0.85
                       },
                       "feature_vector": [0.0] * 35,
                       "matched_rules": ["SQL_INJECTION"],
                   }
    return ThreatEvent(**{**defaults, **fields})


@pytest.fixture
def retrain_jobs(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """
    IDs of accepted retrain jobs, recorded instead of training for minutes
    """
    jobs: list[str] = []

    async def record(job: models_api.RetrainJob, *_args: object) -> None:
        """
        Note the ID of a job in place of training
        """
        jobs.append(job.job_id)

    monkeypatch.setattr(models_api, "_run_retrain", record)
    return jobs


async def _call_every_route(
    client: AsyncClient,
    headers: dict[str,
                  str],
) -> dict[str,
          int]:
    """
    Status code of each documented route, keyed by method and path
    """
    schema = (await client.get("/openapi.json")).json()
    statuses = {}
    for path, operations in schema["paths"].items():
        url = path.replace("{threat_id}", str(uuid.uuid4()))
        for method in operations:
            response = await client.request(
                method,
                url,
                headers = headers,
                json = {"lines": []} if path == "/ingest/batch" else None,
            )
            statuses[f"{method} {path}"] = response.status_code
    return statuses


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {
            "X-API-Key": ""
        },
        {
            "X-API-Key": "a-wrong-secret"
        },
        {
            "X-API-Key": "a-r\u00e9al-secret".encode("latin-1")
        },
    ],
)
async def test_every_route_requires_the_api_key(
    db_client,
    retrain_jobs: list[str],
    monkeypatch: pytest.MonkeyPatch,
    headers: dict[str,
                  str],
) -> None:
    """
    Only the probes answer a caller without the right key
    """
    monkeypatch.setattr(settings, "api_key", API_KEY)

    statuses = await _call_every_route(db_client, headers)
    closed = {
        route: status
        for route, status in statuses.items()
        if route.split()[1] not in OPEN_PATHS
    }

    assert len(closed) >= 6
    assert set(closed.values()) == {401}
    assert retrain_jobs == []


async def test_every_route_accepts_the_api_key(
    db_client,
    retrain_jobs: list[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    The configured key opens every route
    """
    monkeypatch.setattr(settings, "api_key", API_KEY)

    statuses = await _call_every_route(db_client, {"X-API-Key": API_KEY})

    assert 401 not in statuses.values()
    assert len(retrain_jobs) == 1


@pytest.mark.parametrize(
    "host",
    [
        "evil.example:36969",
        "localhost.evil.example:36969",
        "127.0.0.1.evil.example",
        "127x0y0z1:36969",
        "vigil.example.com.evil.example",
        "example.com",
        "backend:8000",
        "[::1",
        "",
    ],
)
async def test_no_route_answers_to_a_name_of_somebody_else(
    host: str,
    db_client: AsyncClient,
    retrain_jobs: list[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Its page may send any header, and can have read the key in the README
    """
    monkeypatch.setattr(settings, "api_key", API_KEY)
    monkeypatch.setattr(settings, "allowed_origins", "https://vigil.example.com")

    headers = {"Host": host, "X-API-Key": API_KEY}
    statuses = await _call_every_route(db_client, headers)
    closed = {
        route: status
        for route, status in statuses.items()
        if route.split()[1] not in OPEN_PATHS
    }

    assert len(closed) >= 6
    assert set(closed.values()) == {421}
    assert retrain_jobs == []


@pytest.mark.parametrize(
    "host",
    [
        "localhost:36969",
        "LOCALHOST",
        "127.0.0.1:36969",
        "[::1]:36969",
        "10.0.0.5:8000",
        "[2001:db8::5]",
        "vigil.internal:8000",
        "vigil.example.com",
        "soc.example.net:8443",
    ],
)
async def test_routes_answer_to_every_name_of_their_own(
    host: str,
    db_client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Nobody can point localhost or an address to another machine, and the other
    names are in the settings
    """
    monkeypatch.setattr(settings, "host", "vigil.internal")
    monkeypatch.setattr(
        settings,
        "allowed_origins",
        "https://vigil.example.com/, http://SOC.example.net:8080",
    )

    response = await db_client.get("/threats", headers = {"Host": host})

    assert response.status_code == 200


@pytest.mark.asyncio
async def test_health_returns_200(db_client) -> None:
    """
    Health endpoint returns 200 with status, uptime, and pipeline flag
    """
    response = await db_client.get("/health")

    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert isinstance(data["uptime_seconds"], int | float)
    assert isinstance(data["pipeline_running"], bool)


@pytest.mark.asyncio
async def test_list_threats_empty(db_client) -> None:
    """
    GET /threats on an empty database returns zero items
    """
    response = await db_client.get("/threats")

    assert response.status_code == 200
    data = response.json()
    assert data["total"] == 0
    assert data["limit"] == 50
    assert data["offset"] == 0
    assert data["items"] == []


@pytest.mark.asyncio
async def test_get_threat_not_found(db_client) -> None:
    """
    GET /threats/{random_id} returns 404 when the event does not exist
    """
    fake_id = uuid.uuid4()
    response = await db_client.get(f"/threats/{fake_id}")

    assert response.status_code == 404
    assert response.json()["detail"] == "Threat event not found"


@pytest.mark.asyncio
async def test_get_threat_by_id(db_session, db_client) -> None:
    """
    Seed a threat event, then fetch it by ID
    """
    event = _event()
    event_id = event.id
    db_session.add(event)
    await db_session.commit()

    response = await db_client.get(f"/threats/{event_id}")

    assert response.status_code == 200
    data = response.json()
    assert data["id"] == str(event_id)
    assert data["source_ip"] == "10.0.0.1"
    assert data["threat_score"] == 0.85
    assert data["severity"] == "HIGH"
    assert data["matched_rules"] == ["SQL_INJECTION"]
    assert data["geo"]["country"] is None


@pytest.mark.parametrize("wanted", ["HIGH", "MEDIUM", "LOW", "high", "Medium"])
async def test_list_threats_severity_filter(
    wanted: str,
    db_session: AsyncSession,
    db_client: AsyncClient,
) -> None:
    """
    Seed threats with different severities and filter by one, in any case
    """
    for severity, score in [("HIGH", 0.9), ("MEDIUM", 0.6), ("LOW", 0.3)]:
        db_session.add(_event(severity = severity, threat_score = score))
    await db_session.commit()

    response = await db_client.get("/threats", params = {"severity": wanted})

    assert response.status_code == 200
    data = response.json()
    assert data["total"] == 1
    assert data["items"][0]["severity"] == wanted.upper()


@pytest.mark.parametrize("severity", ["critical", "HIGHH", "HIGH,MEDIUM", ""])
async def test_threats_refuse_a_severity_they_do_not_know(
    severity: str,
    db_client: AsyncClient,
) -> None:
    """
    An empty list would look like there are no threats
    """
    response = await db_client.get("/threats", params = {"severity": severity})

    assert response.status_code == 422
    assert "MEDIUM" in response.text


@pytest.mark.parametrize(
    ("wanted",
     "found"),
    [
        ("",
         [*CLIENTS]),
        ("203.0.113.1",
         ["203.0.113.1",
          "203.0.113.17"]),
        ("203.0.113.",
         ["203.0.113.1",
          "203.0.113.17"]),
        ("203.0.113.17",
         ["203.0.113.17"]),
        ("::ffff:203.0.113.17",
         ["203.0.113.17"]),
        (
            "20",
            [
                "203.0.113.1",
                "203.0.113.17",
                "2001:db8::7",
                "2001:db8:0:1::7",
                "2001:0DB8::9",
            ]
        ),
        ("198.51.100.2",
         ["::ffff:198.51.100.2"]),
        ("198.51.",
         ["::ffff:198.51.100.2"]),
        ("192.0.2.",
         []),
        ("2001:db8:",
         ["2001:db8::7",
          "2001:db8:0:1::7"]),
        ("2001:DB8:",
         ["2001:db8::7",
          "2001:db8:0:1::7"]),
        ("2001:0db8:",
         ["2001:db8::7",
          "2001:db8:0:1::7"]),
        ("2001:0",
         ["2001:db8::7",
          "2001:db8:0:1::7",
          "2001:0DB8::9"]),
        ("2001:db8::",
         ["2001:db8::7",
          "2001:db8:0:1::7"]),
        ("2001:db8::1:0",
         ["2001:db8:0:1::7"]),
        ("2001:db8:0:0",
         ["2001:db8::7",
          "2001:db8:0:1::7"]),
        ("2001:db8:0:1",
         ["2001:db8:0:1::7"]),
        ("::ffff:20",
         ["203.0.113.1",
          "203.0.113.17"]),
        ("::ffff:",
         ["203.0.113.1",
          "203.0.113.17",
          "::ffff:198.51.100.2"]),
        ("0:0:0:0:0:ffff:198.51",
         ["::ffff:198.51.100.2"]),
        ("2001:0db8:0:0::0007",
         ["2001:db8::7"]),
        ("2001:0db8:0000:0000:0000:0000:0000:0007",
         ["2001:db8::7"]),
        ("2001:0DB8::9",
         ["2001:0DB8::9"]),
        ("unix:",
         ["unix:"]),
    ],
)
async def test_threats_from_addresses_that_begin_with_what_was_typed(
    wanted: str,
    found: list[str],
    db_session: AsyncSession,
    db_client: AsyncClient,
) -> None:
    """
    Nobody is left out because the text is an address already, or because
    nginx writes the address in another way. SQLite is told to take case as
    seriously as PostgreSQL does
    """
    await db_session.execute(text("PRAGMA case_sensitive_like = ON"))
    db_session.add_all([_event(source_ip = client) for client in CLIENTS])
    await db_session.commit()

    response = await db_client.get("/threats", params = {"source_ip": wanted})

    data = response.json()
    assert sorted(item["source_ip"] for item in data["items"]) == sorted(found)
    assert data["total"] == len(found)


async def test_threats_from_the_address_itself_come_first(
    db_session: AsyncSession,
    db_client: AsyncClient,
) -> None:
    """
    They are not lost between newer ones from addresses that only begin with
    it, on whichever page
    """
    newest_first = ["203.0.113.77", "203.0.113.7", "203.0.113.70", "203.0.113.7"]
    for hours, client in enumerate(newest_first):
        db_session.add(_event(timedelta(hours = hours), source_ip = client))
    await db_session.commit()

    pages = []
    for offset in (0, 2):
        wanted = {"source_ip": "203.0.113.7", "limit": 2, "offset": offset}
        answer = (await db_client.get("/threats", params = wanted)).json()
        assert (answer["total"], answer["exact"]) == (4, 2)
        pages.append([event["source_ip"] for event in answer["items"]])

    assert pages == [["203.0.113.7", "203.0.113.7"], ["203.0.113.77", "203.0.113.70"]]


@pytest.mark.parametrize(
    ("wanted",
     "exact"),
    [
        ("203.0.113.7",
         1),
        ("::ffff:203.0.113.7",
         1),
        ("203.0.113.8",
         0),
        ("203.0.113.",
         None),
        ("",
         None),
    ],
)
async def test_threats_from_the_address_itself_are_counted(
    wanted: str,
    exact: int | None,
    db_session: AsyncSession,
    db_client: AsyncClient,
) -> None:
    """
    The answer says where they end. Without a complete address there are none
    """
    for client in ("203.0.113.7", "203.0.113.77", "203.0.113.80"):
        db_session.add(_event(source_ip = client))
    await db_session.commit()

    answer = await db_client.get("/threats", params = {"source_ip": wanted})

    assert answer.json()["exact"] == exact


@pytest.mark.parametrize(
    "wanted",
    [
        "%",
        "203_0",
        "203.0.113.0/24",
        " 203.0.113.1",
        "203.0.113.1\x00",
        "203.0.113.77:443",
        "999.1.1.1",
        "1.2.3.4.5",
        "1" * 100,
        "2001:db8::1::",
        "2001:db8:0:0:0:0:0:0:1",
        "fe80::1%eth0",
        "hello",
        "localhost",
    ],
)
async def test_threats_refuse_what_no_address_begins_with(
    wanted: str,
    db_client: AsyncClient,
) -> None:
    """
    It would find nobody, which would look like nobody has attacked
    """
    response = await db_client.get("/threats", params = {"source_ip": wanted})

    assert response.status_code == 422
    [problem] = response.json()["detail"]
    assert problem["loc"][-1] == "source_ip"
    assert problem["msg"] == "no address begins like this"


@pytest.mark.parametrize(
    ("newest",
     "oldest",
     "paths"),
    [
        (None,
         None,
         ["/now",
          "/yesterday",
          "/last-month"]),
        (None,
         timedelta(days = 2),
         ["/now",
          "/yesterday"]),
        (timedelta(hours = 12),
         None,
         ["/yesterday",
          "/last-month"]),
        (timedelta(hours = 12),
         timedelta(days = 2),
         ["/yesterday"]),
    ],
)
async def test_threats_are_listed_by_the_time_of_the_request(
    newest: timedelta | None,
    oldest: timedelta | None,
    paths: list[str],
    db_session: AsyncSession,
    db_client: AsyncClient,
) -> None:
    """
    since and until ask when a request was sent, not when it was scored, and
    the newest request comes first
    """
    for path, age in {
            "/yesterday": timedelta(days = 1),
            "/last-month": timedelta(days = 30),
            "/now": timedelta(),
    }.items():
        db_session.add(_event(age, request_path = path))
    await db_session.commit()

    now = datetime.now(UTC)
    bounds = {"since": oldest, "until": newest}
    response = await db_client.get(
        "/threats",
        params = {
            name: (now - age).isoformat()
            for name, age in bounds.items()
            if age is not None
        },
    )

    data = response.json()
    assert [event["request_path"] for event in data["items"]] == paths
    assert data["total"] == len(paths)


async def test_threats_of_one_second_keep_their_order(
    db_session: AsyncSession,
    db_client: AsyncClient,
) -> None:
    """
    nginx logs whole seconds, so pages need a second criterion to neither
    repeat an event nor leave one out
    """
    now = datetime.now(UTC)
    for i in (3, 0, 4, 1, 2):
        db_session.add(
            _event(
                requested_at = now,
                created_at = now + timedelta(milliseconds = i),
                request_path = f"/{i}",
            )
        )
    await db_session.commit()

    paths = []
    for offset in (0, 2, 4):
        page = {"limit": 2, "offset": offset}
        items = (await db_client.get("/threats", params = page)).json()["items"]
        paths += [event["request_path"] for event in items]
    assert paths == ["/4", "/3", "/2", "/1", "/0"]


@pytest.mark.parametrize(("offset", "status"), [(2**63 - 1, 200), (2**63, 422)])
async def test_threats_refuse_an_offset_the_database_cannot_hold(
    offset: int,
    status: int,
    db_client: AsyncClient,
) -> None:
    """
    It is a mistake of the caller, who has to learn that, and not one of the
    server
    """
    response = await db_client.get("/threats", params = {"offset": offset})

    assert response.status_code == status


@pytest.mark.asyncio
async def test_stats_empty_window(db_client) -> None:
    """
    GET /stats on an empty database returns zero counts
    """
    response = await db_client.get("/stats")

    assert response.status_code == 200
    data = response.json()
    assert data["time_range"] == "24h"
    assert data["threats_stored"] == 0
    assert data["threats_detected"] == 0
    assert data["severity_breakdown"]["high"] == 0
    assert data["severity_breakdown"]["medium"] == 0
    assert data["severity_breakdown"]["low"] == 0
    assert data["top_source_ips"] == []
    assert data["top_attacked_paths"] == []


@pytest.mark.parametrize(
    ("time_range",
     "count"),
    [("1h",
      1),
     ("6h",
      2),
     ("24h",
      3),
     ("7d",
      4),
     ("30d",
      5)],
)
async def test_stats_cover_the_range_they_name(
    time_range: str,
    count: int,
    db_session: AsyncSession,
    db_client: AsyncClient,
) -> None:
    """
    Every number counts the requests sent within the range, and events that
    were stored today for older requests are left out
    """
    for hours in (0.5, 3, 12, 3 * 24, 20 * 24, 60 * 24):
        db_session.add(_event(timedelta(hours = hours)))
    await db_session.commit()

    response = await db_client.get("/stats", params = {"range": time_range})

    data = response.json()
    assert data["time_range"] == time_range
    assert data["threats_stored"] == count
    assert data["threats_detected"] == count
    assert data["severity_breakdown"]["high"] == count
    assert data["top_source_ips"] == [{"source_ip": "10.0.0.1", "count": count}]
    assert data["top_attacked_paths"] == [{"path": "/admin", "count": count}]


@pytest.mark.parametrize("time_range", ["90d", "24H", "24", ""])
async def test_stats_refuse_a_range_they_do_not_know(
    time_range: str,
    db_client: AsyncClient,
) -> None:
    """
    The numbers of another range would look like the ones that were asked for
    """
    response = await db_client.get("/stats", params = {"range": time_range})

    assert response.status_code == 422
    assert "30d" in response.text


@pytest.mark.asyncio
async def test_model_status(db_client, db_session: AsyncSession) -> None:
    """
    GET /models/status returns the detection mode and the models in use, the
    ensemble first. Models that were replaced are left out
    """
    for model_type, version, is_active in (
        ("autoencoder", "old", False),
        ("autoencoder", "new", True),
        ("ensemble", "new", True),
    ):
        db_session.add(
            ModelMetadata(
                model_type = model_type,
                version = version,
                training_samples = 100,
                metrics = {"f1": 0.9},
                artifact_path = "models",
                is_active = is_active,
                threshold = 1.5,
            )
        )
    await db_session.commit()

    response = await db_client.get("/models/status")

    assert response.status_code == 200
    data = response.json()
    assert (data["detection_mode"], data["models_loaded"]) == ("rules", False)
    assert data["active_models"] == [
        {
            "model_type": model_type,
            "version": "new",
            "training_samples": 100,
            "metrics": {
                "f1": 0.9
            },
            "threshold": 1.5,
        } for model_type in ("ensemble", "autoencoder")
    ]


@pytest.mark.asyncio
async def test_retrain_starts_a_job(db_client, retrain_jobs: list[str]) -> None:
    """
    POST /models/retrain returns 202 and the ID of the job it started
    """
    response = await db_client.post("/models/retrain")

    assert response.status_code == 202
    data = response.json()
    assert data["status"] == "accepted"
    assert len(data["job_id"]) == 32
    assert retrain_jobs == [data["job_id"]]


async def test_one_of_two_simultaneous_retrains_starts(
    db_client: AsyncClient,
    retrain_jobs: list[str],
) -> None:
    """
    Both callers wait for the database, and the second one finds the first job
    """
    answers = await asyncio.gather(
        *(db_client.post("/models/retrain") for _ in range(2))
    )

    assert sorted(answer.status_code for answer in answers) == [202, 409]
    assert len(retrain_jobs) == 1


async def test_retrain_that_cannot_start_is_not_accepted(
    retrain_jobs: list[str],
) -> None:
    """
    Without a database there is nothing to train on. The caller is told so,
    and the status does not show a job that never was
    """
    app = create_app()
    transport = ASGITransport(app = app)
    async with AsyncClient(
            transport = transport,
            base_url = "http://localhost",
    ) as client:
        response = await client.post("/models/retrain")
        status = (await client.get("/models/status")).json()

    assert response.status_code == 503
    assert "database" in response.json()["detail"]
    assert status["last_retrain"] is None
    assert retrain_jobs == []


async def test_retrain_without_redis_is_not_accepted(
    db_client: AsyncClient,
    redis_server: fakeredis.FakeServer,
    retrain_jobs: list[str],
) -> None:
    """
    The ordinary requests to train on are there. A job could only fail, and
    would take the place of the last result
    """
    redis_server.connected = False

    response = await db_client.post("/models/retrain")
    status = (await db_client.get("/models/status")).json()

    assert response.status_code == 503
    assert response.json() == {"detail": "Redis cannot be reached"}
    assert status["last_retrain"] is None
    assert retrain_jobs == []


@pytest.mark.parametrize("path", sorted(OPEN_PATHS))
async def test_probe_answers_to_every_name(db_client: AsyncClient, path: str) -> None:
    """
    Whoever watches the container can have a name for it that the backend does
    not know
    """
    foreign = await db_client.get(path, headers = {"Host": "watched.example:8000"})
    own = await db_client.get(path)

    assert foreign.status_code == own.status_code
    assert foreign.json().keys() == own.json().keys()
