"""
©AngelaMos | 2026
test_training_service.py

Tests which live requests become training data, and with
which label

A review decides whether a stored event is an attack or an
ordinary request. Without one, it is an attack when a payload
rule matched. An alert that only the models or a behavioral
rule raised is then left out, because learning from it would
repeat the system's own guess. Other ordinary requests come
from the samples the dispatcher keeps, at most one per
interval of log time and only from requests that are clearly
not suspicious. Whatever the live data looks like, the
completed dataset holds both classes with ordinary requests
in the majority

Connects to:
  services/training_service - NormalSampler,
                               load_live_vectors
  core/alerts/dispatcher    - AlertDispatcher
  ml/synthetic              - complete_with_synthetic
"""

from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta

import fakeredis.aioredis
import numpy as np
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.alerts.dispatcher import AlertDispatcher
from app.core.detection.rules import RuleEngine, RuleResult
from app.core.ingestion.parsers import ParsedLogEntry
from app.core.ingestion.pipeline import Pipeline, ScoredRequest
from app.models.threat_event import ThreatEvent
from app.services import training_service
from app.services.training_service import load_live_vectors
from ml.synthetic import BASELINE_ATTACK, BASELINE_NORMAL, complete_with_synthetic


START = datetime(2026, 12, 22, 15, tzinfo = UTC)
INTERVAL = training_service.NORMAL_SAMPLE_INTERVAL_SECONDS


@pytest.fixture
async def redis() -> AsyncIterator[fakeredis.aioredis.FakeRedis]:
    """
    In-memory Redis
    """
    client = fakeredis.aioredis.FakeRedis(decode_responses = True)
    yield client
    await client.aclose()


def _event(
    marker: float,
    matched_rules: list[str] | None = None,
    review_label: str | None = None,
) -> ThreatEvent:
    """
    Stored event that can be recognized by the first value of its vector
    """
    return ThreatEvent(
        requested_at = START,
        source_ip = "203.0.113.7",
        request_method = "GET",
        request_path = "/",
        status_code = 200,
        response_size = 100,
        user_agent = "curl/8.11.1",
        threat_score = 0.9,
        severity = "HIGH",
        component_scores = {},
        feature_vector = [marker] * 35,
        matched_rules = matched_rules,
        reviewed = review_label is not None,
        review_label = review_label,
    )


async def test_only_certain_events_get_a_label(
    db_session: AsyncSession,
    redis: fakeredis.aioredis.FakeRedis,
) -> None:
    """
    A payload or a review decides, an alert without either is left out
    """
    db_session.add_all(
        [
            _event(1,
                   ["SQL_INJECTION"]),
            _event(2,
                   ["SCANNER_UA",
                    "PATH_TRAVERSAL"]),
            _event(3,
                   ["RATE_ANOMALY"]),
            _event(4,
                   ["SCANNER_UA",
                    "DOUBLE_ENCODING"]),
            _event(5,
                   []),
            _event(6,
                   None),
            _event(7,
                   ["COMMAND_INJECTION"],
                   review_label = "false_positive"),
            _event(8,
                   ["RATE_ANOMALY"],
                   review_label = "true_positive"),
            _event(9,
                   None,
                   review_label = "true_positive"),
        ]
    )
    await db_session.commit()

    live = await load_live_vectors(db_session, redis)
    assert sorted(vector[0] for vector in live.attack) == [1, 2, 8, 9]
    assert [vector[0] for vector in live.normal] == [7]


async def test_vectors_of_another_length_are_ignored(
    db_session: AsyncSession,
    redis: fakeredis.aioredis.FakeRedis,
) -> None:
    """
    Events stored before a feature was added cannot be mixed with new ones
    """
    old = _event(1, ["XSS"])
    old.feature_vector = [1.0] * 34
    db_session.add_all([old, _event(2, ["XSS"])])
    await db_session.commit()
    await redis.lpush(training_service.NORMAL_SAMPLES_KEY, "[1.0, 2.0]")

    live = await load_live_vectors(db_session, redis)
    assert [vector[0] for vector in live.attack] == [2]
    assert live.normal == []


async def test_newest_events_are_used(
    db_session: AsyncSession,
    redis: fakeredis.aioredis.FakeRedis,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    The number of events is limited, and old ones are dropped first
    """
    monkeypatch.setattr(training_service, "MAX_TRAINING_EVENTS", 3)
    for i in range(5):
        event = _event(i, ["XSS"])
        event.requested_at = START + timedelta(minutes = i)
        db_session.add(event)
    await db_session.commit()

    live = await load_live_vectors(db_session, redis)
    assert sorted(vector[0] for vector in live.attack) == [2, 3, 4]


async def test_no_live_data(db_session: AsyncSession) -> None:
    """
    An empty database without Redis yields nothing to train on
    """
    live = await load_live_vectors(db_session, None)
    assert (live.normal, live.attack) == ([], [])


async def test_ordinary_requests_are_sampled_over_time(
    db_session: AsyncSession,
    redis: fakeredis.aioredis.FakeRedis,
) -> None:
    """
    A busy hour leaves as many samples as a quiet one, with the vectors the
    pipeline computed
    """
    vectors: dict[int, list[float]] = {}
    dispatcher = AlertDispatcher(redis, async_sessionmaker(class_ = AsyncSession))

    async def dispatch(scored: ScoredRequest) -> None:
        """
        Note the vector of a request, and pass the request on to the dispatcher
        """
        vectors[scored.entry.response_size] = scored.feature_vector
        await dispatcher.dispatch(scored)

    pipeline = Pipeline(redis, RuleEngine(), on_result = dispatch)
    await pipeline.start()
    for second in range(INTERVAL * 4):
        moment = START + timedelta(seconds = second)
        await pipeline.raw_queue.put(
            f'203.0.113.7 - - [{moment:%d/%b/%Y:%H:%M:%S %z}] "GET /cart HTTP/1.1" '
            f'200 {second} "-" "Mozilla/5.0 Firefox/134.0"'
        )
    await pipeline.stop()

    live = await load_live_vectors(db_session, redis)
    assert live.attack == []
    assert live.normal == [vectors[INTERVAL * i] for i in (3, 2, 1, 0)]


def _scored(score: float, second: int, matched_rules: list[str]) -> ScoredRequest:
    """
    Request with a given final score, sent some time after START
    """
    return ScoredRequest(
        entry = ParsedLogEntry(
            ip = "203.0.113.7",
            timestamp = START + timedelta(seconds = second),
            method = "GET",
            path = "/",
            query_string = "",
            status_code = 200,
            response_size = 100,
            referer = "",
            user_agent = "curl/8.11.1",
            raw_line = "",
        ),
        features = {},
        feature_vector = [score] * 35,
        rule_result = RuleResult(score,
                                 "LOW",
                                 matched_rules = matched_rules),
        geo = None,
        final_score = score,
    )


async def test_only_unsuspicious_requests_are_samples(
    db_session: AsyncSession,
    redis: fakeredis.aioredis.FakeRedis,
) -> None:
    """
    A request the detection is unsure about is not taught as ordinary
    """
    dispatcher = AlertDispatcher(redis, async_sessionmaker(class_ = AsyncSession))
    for i, score in enumerate((0.45, 0.3, 0.2, 0.0)):
        await dispatcher.dispatch(_scored(score, i * INTERVAL, []))

    live = await load_live_vectors(db_session, redis)
    assert [vector[0] for vector in live.normal] == [0.0, 0.2]


async def test_newest_samples_are_kept(
    db_session: AsyncSession,
    redis: fakeredis.aioredis.FakeRedis,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    The sample list has a fixed length and forgets the oldest requests
    """
    monkeypatch.setattr(training_service, "MAX_NORMAL_SAMPLES", 3)
    dispatcher = AlertDispatcher(redis, async_sessionmaker(class_ = AsyncSession))
    for i in range(5):
        await dispatcher.dispatch(_scored(i / 100, i * INTERVAL, []))

    live = await load_live_vectors(db_session, redis)
    assert [vector[0] for vector in live.normal] == [0.04, 0.03, 0.02]


@pytest.mark.parametrize(
    ("n_normal",
     "n_attack"),
    [(0,
      0),
     (0,
      1500),
     (10,
      0),
     (6000,
      40)],
)
def test_completed_dataset_is_usable(n_normal: int, n_attack: int) -> None:
    """
    Both classes are present, ordinary requests are the majority, and no
    live request is lost
    """
    normal = [[-1.0] * 35] * n_normal
    attack = [[-2.0] * 35] * n_attack
    X, y = complete_with_synthetic(normal, attack)

    assert X.shape == (len(y), 35)
    assert X.dtype == np.float32
    assert (y == 1).sum() == n_attack + BASELINE_ATTACK
    assert (y == 0).sum() >= max(2 * (y == 1).sum(), n_normal + BASELINE_NORMAL)
    assert (y[X[:, 0] == -1.0] == 0).sum() == n_normal
    assert (y[X[:, 0] == -2.0] == 1).sum() == n_attack
