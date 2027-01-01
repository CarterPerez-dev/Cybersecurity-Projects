"""
©AngelaMos | 2026
pipeline.py

Four-stage async pipeline transforming raw nginx log lines into scored threat candidates

Stage 1 (_parse_worker): parses raw lines via parse_combined into ParsedLogEntry.
Stage 2 (_feature_worker): enriches with GeoIP lookup, extracts 23 per-request features,
aggregates 12 windowed features via Redis-backed WindowAggregator, and encodes the
merged 35-dim float vector. Stage 3 (_detection_worker): takes the requests that are
waiting, up to batch_size, runs ML ensemble inference on them in one call if models are
loaded, scores each via RuleEngine, combines the scores (fuse with configurable weights,
blend with rule score at 0.7 ML weight), and persists the scores of the models and their
versions on ScoredRequest. The rule score is a floor: the models can raise it, never
lower it, so a matched payload alerts whatever the models say, and also when they fail.
Stage 4 (_dispatch_worker): forwards ScoredRequests via the on_result callback. Stages
are connected by sized asyncio.Queues with poison-pill shutdown propagation.
EnrichedRequest and ScoredRequest dataclasses carry data between stages. A ScoredRequest
has the ID and the time of detection that its threat event gets, so it stays one event
however often somebody tries to store it, and keeps that time however late this works

A dependency that fails costs what it contributes, and not the request. Without GeoIP
the location is unknown. Without Redis the windowed features describe the request alone,
and the RedisBreaker keeps the next requests from waiting for a server that does not
answer. Pipeline.stats counts every failure, and each kind is logged once a minute

Connects to:
  core/ingestion/parsers    - parse_combined
  core/enrichment/geoip     - GeoIPService.lookup
  core/features/extractor   - extract_request_features
  core/features/aggregator  - WindowAggregator, ClientWindow
  core/features/encoder     - encode_for_inference
  core/log_config           - Throttle for repeated failures
  core/redis_manager        - RedisBreaker
  core/detection/rules      - RuleEngine.score_request
  core/detection/inference  - InferenceEngine.predict
  core/detection/ensemble   - normalize/fuse/blend scores
  core/alerts/dispatcher    - on_result callback
"""

import asyncio
import logging
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING

import redis.asyncio as aioredis
from redis.exceptions import RedisError

from app.core.detection.ensemble import (
    DEFAULT_ENSEMBLE_WEIGHTS,
    blend_scores,
    fuse_scores,
    normalize_predictions,
)
from app.core.detection.rules import RuleEngine, RuleResult
from app.core.enrichment.geoip import GeoIPService, GeoResult
from app.core.features.aggregator import ClientWindow, WindowAggregator
from app.core.features.encoder import encode_for_inference
from app.core.features.extractor import extract_request_features
from app.core.ingestion.parsers import ParsedLogEntry, parse_combined
from app.core.log_config import Throttle
from app.core.redis_manager import RedisBreaker

try:
    import numpy as np
except ImportError:
    np = None  # type: ignore[assignment]

if TYPE_CHECKING:
    from app.core.detection.inference import InferenceEngine


logger = logging.getLogger(__name__)


@dataclass(slots = True)
class EnrichedRequest:
    """
    A parsed log entry enriched with extracted features and GeoIP data
    """

    entry: ParsedLogEntry
    features: dict[str, int | float | bool | str]
    feature_vector: list[float]
    geo: GeoResult | None


@dataclass(slots = True)
class ScoredRequest:
    """
    A fully scored request ready for dispatch
    """

    entry: ParsedLogEntry
    features: dict[str, int | float | bool | str]
    feature_vector: list[float]
    geo: GeoResult | None
    rule_result: RuleResult
    final_score: float = 0.0
    detection_mode: str = "rules"
    ml_scores: dict[str, float] | None = None
    model_version: str | None = None
    event_id: uuid.UUID = field(default_factory = uuid.uuid4)
    detected_at: datetime = field(default_factory = lambda: datetime.now(UTC))


class Pipeline:
    """
    Four-stage async pipeline that transforms raw log lines
    into scored threat candidates

    Stages:
        raw_queue -> [parse] -> parsed_queue -> [enrich+features]
        -> feature_queue -> [detect] -> alert_queue -> [dispatch]
    """
    def __init__(
        self,
        redis_client: aioredis.Redis[str],
        rule_engine: RuleEngine,
        geoip: GeoIPService | None = None,
        on_result: (Callable[[ScoredRequest],
                             Awaitable[None]] | None) = None,
        inference_engine: InferenceEngine | None = None,
        ensemble_weights: dict[str,
                               float] | None = None,
        raw_queue_size: int = 1000,
        parsed_queue_size: int = 500,
        feature_queue_size: int = 200,
        alert_queue_size: int = 100,
        batch_size: int = 32,
        redis_breaker: RedisBreaker | None = None,
    ) -> None:
        self.raw_queue: asyncio.Queue[str
                                      | None] = asyncio.Queue(maxsize = raw_queue_size)
        self._parsed_queue: asyncio.Queue[ParsedLogEntry
                                          | None] = asyncio.Queue(
                                              maxsize = parsed_queue_size
                                          )
        self._feature_queue: asyncio.Queue[EnrichedRequest
                                           | None] = asyncio.Queue(
                                               maxsize = feature_queue_size
                                           )
        self._alert_queue: asyncio.Queue[ScoredRequest | None] = asyncio.Queue(
            maxsize = alert_queue_size
        )

        self._aggregator = WindowAggregator(redis_client)
        self._rule_engine = rule_engine
        self._geoip = geoip
        self._on_result = on_result
        self._inference_engine = inference_engine
        self._model_version = inference_engine.version if inference_engine else None
        self._ensemble_weights = ensemble_weights or DEFAULT_ENSEMBLE_WEIGHTS
        self._batch_size = batch_size
        self._redis_breaker = redis_breaker or RedisBreaker()
        self._throttle = Throttle()
        self._tasks: list[asyncio.Task[None]] = []
        self._stats: dict[str,
                          int] = {
                              "parsed": 0,
                              "parse_errors": 0,
                              "enriched": 0,
                              "geoip_errors": 0,
                              "window_errors": 0,
                              "enrich_errors": 0,
                              "scored": 0,
                              "inference_errors": 0,
                              "score_errors": 0,
                              "dispatched": 0,
                              "dispatch_errors": 0,
                          }

    @property
    def stats(self) -> dict[str, int]:
        """
        Return a snapshot of per-stage processed/error counters
        """
        return dict(self._stats)

    async def start(self) -> None:
        """
        Spawn worker tasks for each pipeline stage
        """
        self._tasks = [
            asyncio.create_task(self._parse_worker(),
                                name = "parse"),
            asyncio.create_task(self._feature_worker(),
                                name = "feature"),
            asyncio.create_task(self._detection_worker(),
                                name = "detection"),
            asyncio.create_task(self._dispatch_worker(),
                                name = "dispatch"),
        ]
        logger.info("Pipeline started — 4 stage workers running")

    async def stop(self) -> None:
        """
        Send a poison pill through the chain and wait
        for all workers to exit
        """
        await self.raw_queue.put(None)
        await asyncio.gather(*self._tasks)
        logger.info("Pipeline stopped — all workers exited")

    async def _parse_worker(self) -> None:
        """
        Stage 1: Parse raw log lines into structured entries
        """
        while True:
            line = await self.raw_queue.get()
            if line is None:
                self.raw_queue.task_done()
                await self._parsed_queue.put(None)
                break
            try:
                entry = parse_combined(line)
                if entry is not None:
                    await self._parsed_queue.put(entry)
                    self._stats["parsed"] += 1
                else:
                    self._report(
                        "parse_errors",
                        "Log line skipped, it is not in nginx's combined format",
                    )
            except Exception as exc:
                self._report("parse_errors", "Parse error", exc)
            self.raw_queue.task_done()

    async def _feature_worker(self) -> None:
        """
        Stage 2: Enrich with GeoIP, extract per-request
        features, aggregate per-IP windowed features,
        and encode the 35-dim vector
        """
        while True:
            entry = await self._parsed_queue.get()
            if entry is None:
                self._parsed_queue.task_done()
                await self._feature_queue.put(None)
                break
            try:
                geo = await self._locate(entry.ip)
                features = extract_request_features(
                    entry,
                    (geo.country or "") if geo else ""
                )
                features.update(
                    await self._windowed_features(entry,
                                                  int(features["path_depth"]))
                )
                await self._feature_queue.put(
                    EnrichedRequest(
                        entry = entry,
                        features = features,
                        feature_vector = encode_for_inference(features),
                        geo = geo,
                    )
                )
                self._stats["enriched"] += 1
            except Exception as exc:
                self._report(
                    "enrich_errors",
                    f"Feature extraction failed for {entry.ip}",
                    exc
                )
            self._parsed_queue.task_done()

    async def _locate(self, ip: str) -> GeoResult | None:
        """
        Where the client is, or None if that cannot be told
        """
        if self._geoip is None:
            return None
        try:
            return await self._geoip.lookup(ip)
        except Exception as exc:
            self._report("geoip_errors", f"GeoIP lookup failed for {ip}", exc)
            return None

    async def _windowed_features(
        self,
        entry: ParsedLogEntry,
        path_depth: int,
    ) -> dict[str,
              float]:
        """
        What the client did recently. While Redis cannot be used, that is
        this request alone
        """
        timestamp = entry.timestamp.timestamp()
        try:
            with self._redis_breaker.guard():
                return await self._aggregator.record_and_aggregate(
                    ip = entry.ip,
                    request_id = uuid.uuid4().hex,
                    path = entry.path,
                    path_depth = path_depth,
                    method = entry.method,
                    status_code = entry.status_code,
                    user_agent = entry.user_agent,
                    response_size = entry.response_size,
                    timestamp = timestamp,
                )
        except RedisError as exc:
            self._report(
                "window_errors",
                f"Request scored without the history of its client: {exc}",
            )
        return ClientWindow.of_one_request(
            path_depth,
            entry.method,
            entry.status_code,
            entry.response_size,
            timestamp,
        ).features()

    async def _detection_worker(self) -> None:
        """
        Stage 3: Score enriched requests using the rule
        engine, optionally enhanced with ML ensemble
        """
        running = True
        while running:
            batch, running = await self._next_batch()
            model_scores = await self._score_with_ml(batch)
            for enriched, per_model in zip(batch, model_scores, strict = True):
                try:
                    scored = self._score_request(enriched, per_model)
                    await self._alert_queue.put(scored)
                    self._stats["scored"] += 1
                except Exception as exc:
                    self._report("score_errors", "Detection failed", exc)
                self._feature_queue.task_done()
        await self._alert_queue.put(None)

    async def _next_batch(self) -> tuple[list[EnrichedRequest], bool]:
        """
        Wait for one enriched request and take along those already
        queued behind it. False once the poison pill is reached
        """
        batch: list[EnrichedRequest] = []
        item = await self._feature_queue.get()
        while item is not None:
            batch.append(item)
            if len(batch) >= self._batch_size or self._feature_queue.empty():
                return batch, True
            item = self._feature_queue.get_nowait()
        self._feature_queue.task_done()
        return batch, False

    async def _score_with_ml(
        self,
        batch: list[EnrichedRequest],
    ) -> list[dict[str,
                   float]] | list[None]:
        """
        Normalized per-model scores for each request, or None for all of
        them without usable models. Inference runs in a worker thread, so
        the stages before this one keep filling the next batch
        """
        engine = self._inference_engine
        if engine is None or not engine.is_loaded or np is None or not batch:
            return [None] * len(batch)

        vectors = np.array(
            [enriched.feature_vector for enriched in batch],
            dtype = np.float32,
        )
        raw = None
        try:
            raw = await asyncio.to_thread(engine.predict, vectors)
        except Exception as exc:
            self._report(
                "inference_errors",
                f"Inference failed, {len(batch)} requests left to the rules",
                exc
            )
        if raw is None:
            return [None] * len(batch)
        return normalize_predictions(raw, engine.threshold)

    def _score_request(
        self,
        enriched: EnrichedRequest,
        per_model: dict[str,
                        float] | None,
    ) -> ScoredRequest:
        """
        Combine the rule score with the model scores, if there are any
        """
        rule_result = self._rule_engine.score_request(enriched.features, enriched.entry)
        final_score = rule_result.threat_score
        if per_model is not None:
            fused = fuse_scores(per_model, self._ensemble_weights)
            final_score = max(final_score, blend_scores(fused, final_score))

        return ScoredRequest(
            entry = enriched.entry,
            features = enriched.features,
            feature_vector = enriched.feature_vector,
            geo = enriched.geo,
            rule_result = rule_result,
            final_score = final_score,
            detection_mode = "rules" if per_model is None else "hybrid",
            ml_scores = per_model,
            model_version = None if per_model is None else self._model_version,
        )

    async def _dispatch_worker(self) -> None:
        """
        Stage 4: Dispatch scored results via the
        on_result callback
        """
        while True:
            scored = await self._alert_queue.get()
            if scored is None:
                self._alert_queue.task_done()
                break
            try:
                if self._on_result is not None:
                    await self._on_result(scored)
                self._stats["dispatched"] += 1
            except Exception as exc:
                self._report(
                    "dispatch_errors",
                    f"Dispatch failed for {scored.entry.ip}",
                    exc
                )
            self._alert_queue.task_done()

    def _report(
        self,
        counter: str,
        message: str,
        cause: Exception | None = None,
    ) -> None:
        """
        Count a failure, and log one of its kind per minute
        """
        self._stats[counter] += 1
        if self._throttle.allows(counter):
            logger.error(
                "%s (%d so far)",
                message,
                self._stats[counter],
                exc_info = cause
            )
