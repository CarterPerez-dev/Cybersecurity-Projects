"""
©AngelaMos | 2026
test_training_parity.py

Tests that the models are trained on what they later see

Writes synthetic requests as nginx log lines, sends them
through the real pipeline on fakeredis, and compares every
feature vector with the one the training code computed for the
same request. Also checks that training rows cover the
situations live traffic comes in: every weekday, clients with
and without a known country, first requests and long sessions,
and query strings encoded the way clients encode them. Rows
from the CSIC loader need clients, times, and answers as well

Connects to:
  ml/sessions             - as_sessions, vectorize, country_of
  ml/synthetic            - request generators
  ml/data_loader          - load_csic_normal
  core/ingestion/pipeline - Pipeline
"""

import random
from pathlib import Path

import fakeredis.aioredis
import numpy as np
import pytest
from sklearn.metrics import roc_auc_score

from app.core.detection.rules import RuleEngine
from app.core.enrichment.geoip import GeoResult
from app.core.features.mappings import FEATURE_ORDER, WINDOWED_FEATURE_NAMES
from app.core.ingestion.parsers import ParsedLogEntry, parse_combined
from app.core.ingestion.pipeline import Pipeline, ScoredRequest
from ml.data_loader import load_csic_normal
from ml.sessions import as_sessions, country_of, vectorize
from ml.synthetic import (
    NORMAL_UAS,
    generate_log4shell_requests,
    generate_mixed_dataset,
    generate_normal_requests,
    generate_sqli_requests,
    generate_traversal_requests,
    generate_xss_requests,
)


CSIC_REQUESTS = 1000


@pytest.fixture(autouse = True)
def fixed_seed() -> None:
    """
    Make the generated requests the same in every run, except for their times.
    Those count back from now, so tests about times need many clients
    """
    random.seed(7)


class TrainingGeoIP:
    """
    GeoIP service that knows the countries the training data assumes
    """
    async def lookup(self, ip: str) -> GeoResult | None:
        """
        Resolve an address the way vectorize does
        """
        country = country_of(ip)
        return GeoResult(country) if country else None


def _as_log_line(entry: ParsedLogEntry) -> str:
    """
    The combined log line nginx writes for a request
    """
    uri = f"{entry.path}?{entry.query_string}" if entry.query_string else entry.path
    return (
        f"{entry.ip} - - [{entry.timestamp:%d/%b/%Y:%H:%M:%S %z}] "
        f'"{entry.method} {uri} HTTP/1.1" {entry.status_code} {entry.response_size} '
        f'"{entry.referer or "-"}" "{entry.user_agent}"'
    )


async def _live_vectors(lines: list[str]) -> list[list[float]]:
    """
    Feature vectors the running pipeline computes for log lines
    """
    results: list[ScoredRequest] = []

    async def collect(scored: ScoredRequest) -> None:
        results.append(scored)

    pipeline = Pipeline(
        redis_client = fakeredis.aioredis.FakeRedis(decode_responses = True),
        rule_engine = RuleEngine(),
        geoip = TrainingGeoIP(),
        on_result = collect,
    )
    await pipeline.start()
    for line in lines:
        await pipeline.raw_queue.put(line)
    await pipeline.stop()
    return [scored.feature_vector for scored in results]


async def test_training_vectors_equal_live_vectors() -> None:
    """
    All 35 features of every row match what the pipeline computes
    """
    entries = as_sessions(
        [
            *generate_normal_requests(300),
            *generate_sqli_requests(30),
            *generate_xss_requests(30),
            *generate_traversal_requests(30),
            *generate_log4shell_requests(30),
        ],
        NORMAL_UAS,
    )
    live = await _live_vectors([_as_log_line(entry) for entry in entries])

    assert len(live) == len(entries)
    np.testing.assert_allclose(vectorize(entries), live, rtol = 1e-9)


def test_generated_requests_survive_the_log_format() -> None:
    """
    Payloads are stored as nginx logs them, so writing and parsing is lossless
    """
    entries = as_sessions(
        [
            *generate_sqli_requests(60),
            *generate_xss_requests(60),
            *generate_traversal_requests(60),
            *generate_log4shell_requests(60),
        ],
        NORMAL_UAS,
    )
    for entry in entries:
        parsed = parse_combined(_as_log_line(entry))
        assert parsed is not None
        assert (parsed.path,
                parsed.query_string,
                parsed.user_agent) == (
                    entry.path,
                    entry.query_string,
                    entry.user_agent,
                )


def _column(X: np.ndarray, name: str) -> np.ndarray:
    """
    One feature of a training matrix
    """
    return X[:, FEATURE_ORDER.index(name)]


def test_normal_rows_cover_live_conditions() -> None:
    """
    No weekday, client type, or stage of a visit is unknown to the models
    """
    X, y = generate_mixed_dataset(8000, 300)
    normal = X[y == 0]

    assert set(_column(normal, "day_of_week")) == set(range(7))
    assert len(set(_column(normal, "hour_of_day"))) == 24
    assert len(set(_column(normal, "country_code"))) > 5
    assert (_column(normal, "country_code") == 0).any()
    assert set(_column(normal, "is_private_ip")) == {0, 1}
    assert set(_column(normal, "has_encoded_chars")) == {0, 1}
    assert (_column(normal, "req_count_10m") == 1).any()
    assert _column(normal, "req_count_10m").max() > 50
    assert _column(normal, "ua_length").min() < 25
    for name in WINDOWED_FEATURE_NAMES:
        assert len(set(_column(normal, name))) > 1, name


def test_no_context_feature_gives_the_label_away() -> None:
    """
    Attacks and normal requests come from the same kinds of clients and get
    the same kinds of answers, so a forest has to look at the request itself
    """
    X, y = generate_mixed_dataset(12000, 12000)
    context = [
        "status_code",
        "response_size",
        "hour_of_day",
        "day_of_week",
        "country_code",
        "is_private_ip",
        *WINDOWED_FEATURE_NAMES,
    ]
    for name in context:
        assert abs(roc_auc_score(y, _column(X, name)) - 0.5) < 0.15, name


def test_csic_rows_have_context_too(tmp_path: Path) -> None:
    """
    The CSIC dataset holds bare requests, and gets clients and times as well
    """
    path = tmp_path / "normalTrafficTraining.txt"
    path.write_text(
        "".join(
            f"GET /tienda1/publico/vac{i}.jsp?id={i} HTTP/1.1\n"
            "Host: localhost:8080\nUser-Agent: Mozilla/5.0 (Konqueror/3.5)\n\n"
            for i in range(CSIC_REQUESTS)
        )
    )
    X, y = load_csic_normal(path)

    assert len(X) == len(y) == CSIC_REQUESTS
    assert (_column(X, "req_count_10m") >= 1).all()
    assert len(set(_column(X, "day_of_week"))) > 1
    assert (_column(X, "avg_response_size_5m") > 0).any()
