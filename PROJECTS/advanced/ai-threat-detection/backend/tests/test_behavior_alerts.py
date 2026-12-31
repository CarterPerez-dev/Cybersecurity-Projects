"""
©AngelaMos | 2026
test_behavior_alerts.py

Tests that scanning, brute force, and flooding raise alerts,
and that each raises a few alerts instead of one per request

Every scenario is a list of nginx log lines pushed through a
real Pipeline and AlertDispatcher on fakeredis and SQLite.
Both detection modes are covered: rules only, and hybrid with
a stand-in for models that see nothing wrong, which is the
hardest case for a rule match to survive. Also checks that a
payload is stored every time it is sent, that clients and
time windows are counted separately, and that neither a
visitor's first 404s nor pages made of many files count as
an attack

Connects to:
  core/alerts/dispatcher  - AlertDispatcher
  core/detection/rules    - RuleEngine
  core/ingestion/pipeline - Pipeline
"""

from collections.abc import AsyncIterator, Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import fakeredis.aioredis
import numpy as np
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from app.core.alerts import ALERTS_CHANNEL
from app.core.alerts.dispatcher import BEHAVIOR_ALERT_WINDOW_SECONDS, AlertDispatcher
from app.core.detection.rules import RuleEngine
from app.core.ingestion.pipeline import Pipeline
from app.models.threat_event import ThreatEvent


START = datetime(2026, 12, 22, 15, 0, 0, tzinfo = UTC)
BROWSER = "Mozilla/5.0 (X11; Linux x86_64; rv:134.0) Gecko/20100101 Firefox/134.0"
NIKTO = "Mozilla/5.00 (Nikto/2.1.6) (Evasions:None) (Test:Port Check)"

MAX_ALERTS_PER_SCENARIO = 6


class UnsuspiciousModels:
    """
    Inference engine whose three models find every request normal
    """
    is_loaded = True
    threshold = 1.0
    version = "unsuspicious"

    def predict(self, batch: np.ndarray) -> dict[str, list[float]]:
        """
        Lowest score each model can give, for every row
        """
        rows = len(batch)
        return {"ae": [0.0] * rows, "rf": [0.0] * rows, "if": [1.0] * rows}


@dataclass
class Outcome:
    """
    What one batch of log lines left behind
    """

    stored: list[ThreatEvent]
    published: int


Process = Callable[[Sequence[str]], object]


def _line(
    target: str,
    offset_seconds: float = 0,
    ip: str = "203.0.113.7",
    method: str = "GET",
    status: int = 200,
    user_agent: str = BROWSER,
) -> str:
    """
    One nginx combined log line, offset_seconds after START
    """
    moment = START + timedelta(seconds = int(offset_seconds))
    return (
        f"{ip} - - [{moment:%d/%b/%Y:%H:%M:%S %z}] "
        f'"{method} {target} HTTP/1.1" {status} 150 "-" "{user_agent}"'
    )


SCENARIOS: dict[str,
                list[str]] = {
                    "SCANNER_UA": [
                        _line(f"/probe/{i}",
                              i / 5,
                              status = 404,
                              user_agent = NIKTO) for i in range(300)
                    ],
                    "HIGH_ERROR_RATE": [
                        _line("/login",
                              i / 10,
                              method = "POST",
                              status = 401) for i in range(600)
                    ],
                    "RATE_ANOMALY": [_line("/",
                                           i / 20) for i in range(1200)],
                }


@pytest.fixture(params = ["rules", "hybrid"])
async def process(
    request: pytest.FixtureRequest,
    db_engine: AsyncEngine,
) -> AsyncIterator[Process]:
    """
    Run log lines through the pipeline and dispatcher in one detection mode
    """
    redis = fakeredis.aioredis.FakeRedis(decode_responses = True)
    sessions = async_sessionmaker(
        db_engine,
        class_ = AsyncSession,
        expire_on_commit = False
    )
    models = UnsuspiciousModels() if request.param == "hybrid" else None

    async def run(lines: Sequence[str]) -> Outcome:
        """
        Send the lines through a new pipeline and read what it stored and published
        """
        async with redis.pubsub() as channel:
            await channel.subscribe(ALERTS_CHANNEL)
            dispatcher = AlertDispatcher(redis, sessions)
            pipeline = Pipeline(
                redis_client = redis,
                rule_engine = RuleEngine(),
                on_result = dispatcher.dispatch,
                inference_engine = models,
            )
            await pipeline.start()
            for line in lines:
                await pipeline.raw_queue.put(line)
            await pipeline.stop()
            await dispatcher.stop()
            assert pipeline.stats["dispatched"] == len(lines)

            published = 0
            while (message := await channel.get_message(timeout = 0.01)) is not None:
                published += message["type"] == "message"

        async with sessions() as session:
            stored = (await session.execute(select(ThreatEvent))).scalars().all()
        return Outcome(stored = list(stored), published = published)

    yield run
    await redis.aclose()


@pytest.mark.parametrize("rule", SCENARIOS)
async def test_sustained_behavior_raises_a_few_alerts(
    process: Process,
    rule: str,
) -> None:
    """
    A scan, a brute force, and a flood are each stored and published, not repeated
    """
    outcome = await process(SCENARIOS[rule])

    assert any(rule in (event.matched_rules or []) for event in outcome.stored)
    assert len(outcome.stored) <= MAX_ALERTS_PER_SCENARIO
    assert outcome.published == len(outcome.stored)


async def test_payloads_are_stored_every_time(process: Process) -> None:
    """
    A scanner that sends attack payloads gets one stored event per payload
    """
    lines = [
        _line(f"/item?id={i}%27+OR+1%3D1--",
              i,
              user_agent = NIKTO) for i in range(30)
    ]
    outcome = await process(lines)

    assert len(outcome.stored) == len(lines)


async def test_each_client_and_window_alerts_once(process: Process) -> None:
    """
    Two scanners seen in two windows make four alerts
    """
    lines = [
        _line(
            "/",
            window * BEHAVIOR_ALERT_WINDOW_SECONDS + i,
            ip = ip,
            user_agent = NIKTO
        )
        for window in range(2)
        for ip in ("203.0.113.7", "203.0.113.8")
        for i in range(10)
    ]
    outcome = await process(lines)

    assert len(outcome.stored) == 4


async def test_first_errors_of_a_visitor_are_not_an_anomaly(process: Process) -> None:
    """
    A visitor who opens with a few 404s does not trip the error rate rule
    """
    lines = [_line(f"/missing/{i}", i, status = 404) for i in range(5)]
    outcome = await process(lines)

    assert outcome.stored == []


async def test_pages_with_many_files_are_not_a_flood(process: Process) -> None:
    """
    A visitor who opens three pages of 80 files each within a minute raises
    no alert
    """
    lines = [
        _line(f"/assets/{page}/{file}.js",
              page * 20) for page in range(3) for file in range(80)
    ]
    outcome = await process(lines)

    assert outcome.stored == []
