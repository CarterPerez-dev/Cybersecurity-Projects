"""
©AngelaMos | 2026
training_service.py

Selection of live requests as training data for a retrain

Only requests that alert are stored as threat events. Models
trained on those alone would learn that everything from this
site is an attack, so NormalSampler keeps the feature vectors
of some ordinary requests in a Redis list: at most one per
NORMAL_SAMPLE_INTERVAL_SECONDS of log time, which gives quiet
and busy hours the same weight, and the newest
MAX_NORMAL_SAMPLES of them, about a week. A request scoring
SCORE_NORMAL_CEILING or more is not clearly ordinary and is
not kept

load_live_vectors returns these samples together with the
stored events that have a reliable label: a review, or a
payload rule that matched. An alert that only the models or a
behavioral rule raised says nothing certain about the request,
and training on it would repeat the system's own guess

Connects to:
  core/alerts/dispatcher  - NormalSampler
  api/models_api          - load_live_vectors
  core/features/
    patterns              - PATTERN_RULES
  core/redis_manager      - RedisBreaker
  models/threat_event     - ThreatEvent
"""

import json
from contextlib import suppress
from typing import NamedTuple

import redis.asyncio as aioredis
from redis.exceptions import RedisError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlmodel import col

from app.core.features.mappings import FEATURE_ORDER
from app.core.features.patterns import PATTERN_RULES
from app.core.ingestion.pipeline import ScoredRequest
from app.core.redis_manager import RedisBreaker
from app.models.threat_event import ThreatEvent


NORMAL_SAMPLES_KEY = "training:normal"
NORMAL_SAMPLE_INTERVAL_SECONDS = 30
MAX_NORMAL_SAMPLES = 20_000
SCORE_NORMAL_CEILING = 0.3

MAX_TRAINING_EVENTS = 10_000
ATTACK_LABEL = "true_positive"

_PAYLOAD_RULES = frozenset(rule.name for rule in PATTERN_RULES)


class LiveVectors(NamedTuple):
    """
    Feature vectors of live requests, by label
    """

    normal: list[list[float]]
    attack: list[list[float]]


class NormalSampler:
    """
    Keeps some ordinary requests for the next retrain
    """
    def __init__(
        self,
        redis_client: aioredis.Redis[str],
        redis_breaker: RedisBreaker,
    ) -> None:
        self._redis = redis_client
        self._redis_breaker = redis_breaker
        self._last_sample = 0.0

    async def offer(self, scored: ScoredRequest) -> None:
        """
        Keep the request if it is ordinary and the last sample is old enough.
        A sample that Redis cannot take is skipped
        """
        moment = scored.entry.timestamp.timestamp()
        if scored.final_score >= SCORE_NORMAL_CEILING:
            return
        if abs(moment - self._last_sample) < NORMAL_SAMPLE_INTERVAL_SECONDS:
            return

        self._last_sample = moment
        update = self._redis.pipeline()
        update.lpush(NORMAL_SAMPLES_KEY, json.dumps(scored.feature_vector))
        update.ltrim(NORMAL_SAMPLES_KEY, 0, MAX_NORMAL_SAMPLES - 1)
        with suppress(RedisError), self._redis_breaker.guard():
            await update.execute()


async def load_live_vectors(
    session: AsyncSession,
    redis_client: aioredis.Redis[str] | None,
) -> LiveVectors:
    """
    Labeled feature vectors of the newest stored events and samples
    """
    normal: list[list[float]] = []
    attack: list[list[float]] = []
    if redis_client is not None:
        samples = await redis_client.lrange(NORMAL_SAMPLES_KEY, 0, -1)
        normal.extend(json.loads(sample) for sample in samples)

    events = await session.execute(
        select(
            col(ThreatEvent.feature_vector),
            col(ThreatEvent.matched_rules),
            col(ThreatEvent.reviewed),
            col(ThreatEvent.review_label),
        ).order_by(col(ThreatEvent.requested_at).desc()).limit(MAX_TRAINING_EVENTS)
    )
    for vector, matched_rules, reviewed, review_label in events:
        if reviewed and review_label:
            is_attack = review_label == ATTACK_LABEL
        elif _PAYLOAD_RULES.intersection(matched_rules or ()):
            is_attack = True
        else:
            continue
        (attack if is_attack else normal).append(vector)

    return LiveVectors(_with_every_feature(normal), _with_every_feature(attack))


def _with_every_feature(vectors: list[list[float]]) -> list[list[float]]:
    """
    Leave out vectors stored when the list of features was a different one
    """
    return [vector for vector in vectors if len(vector) == len(FEATURE_ORDER)]
