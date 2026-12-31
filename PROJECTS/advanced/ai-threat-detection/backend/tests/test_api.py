"""
©AngelaMos | 2026
test_api.py

Tests the FastAPI REST endpoints for health, threats, stats,
and model management using an in-memory database

Checks that all routes in the OpenAPI schema but the probes
ask for the API key.
Validates /health returns status, uptime, and pipeline flag.
Tests /threats: empty list returns zero total, random UUID
returns 404, seeded event is fetchable by ID with its score,
severity, and rules, severity filter returns only matching
items and refuses unknown severities, and events are filtered
and sorted by the time of the request.
Tests /stats returns zeroed counts on empty window, counts
exactly the range it was asked for, and refuses others.
Tests /models/status returns detection_mode and
active_models list, and POST /models/retrain returns 202
with a 32-char job ID. The job itself is replaced here,
test_retrain runs it

Connects to:
  api/health     - liveness endpoint
  api/threats    - list of threats, and one by ID
  api/stats      - statistics endpoint
  api/models_api - model status and retrain
"""

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import models_api
from app.config import settings
from app.models.threat_event import ThreatEvent


API_KEY = "a-real-secret"
OPEN_PATHS = {"/health", "/ready"}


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
async def test_model_status(db_client) -> None:
    """
    GET /models/status returns detection mode and active model list
    """
    response = await db_client.get("/models/status")

    assert response.status_code == 200
    data = response.json()
    assert "detection_mode" in data
    assert "active_models" in data
    assert isinstance(data["active_models"], list)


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
