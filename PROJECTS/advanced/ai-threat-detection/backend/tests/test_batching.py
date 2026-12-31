"""
©AngelaMos | 2026
test_batching.py

Tests that the detection stage scores queued requests in
batches without holding up the rest of the pipeline

A stand-in inference engine records the size of every batch.
Its first call does not return until the pipeline has
enriched every remaining line, which only works if inference
leaves the event loop free, and which leaves a full queue
behind for the next calls. Also checks that each request gets
the scores of its own row, and that a failing model call
costs the model scores and not the requests

Connects to:
  core/ingestion/pipeline - Pipeline and its batch_size
"""

import asyncio
import threading

import fakeredis.aioredis
import numpy as np

from app.core.detection.rules import RuleEngine
from app.core.features.mappings import FEATURE_ORDER
from app.core.ingestion.pipeline import Pipeline, ScoredRequest


N_REQUESTS = 100
BATCH_SIZE = 32
PATH_LENGTH = FEATURE_ORDER.index("path_length")
WAIT_SECONDS = 10


class RecordingModels:
    """
    Inference engine that scores a request by the length of its path
    """
    is_loaded = True
    threshold = 1.0
    version = "recording"

    def __init__(self) -> None:
        self.batches: list[int] = []
        self.rest_is_queued = threading.Event()
        self.loop_kept_running = False

    def predict(self, batch: np.ndarray) -> dict[str, list[float]]:
        """
        Record the batch, holding the first one until the queue is full
        """
        if not self.batches:
            self.loop_kept_running = self.rest_is_queued.wait(WAIT_SECONDS)
        self.batches.append(len(batch))
        return {
            "ae": [0.0] * len(batch),
            "rf": (batch[:,
                         PATH_LENGTH] / N_REQUESTS).tolist(),
            "if": [1.0] * len(batch),
        }


class BrokenModels(RecordingModels):
    """
    Inference engine whose model call always fails
    """
    def predict(self, batch: np.ndarray) -> dict[str, list[float]]:
        """
        Raise an error in place of returning scores
        """
        raise RuntimeError("invalid model")


async def _score(models: RecordingModels) -> tuple[list[ScoredRequest], dict[str, int]]:
    """
    Run lines with paths of increasing length through a pipeline
    """
    results: list[ScoredRequest] = []

    async def collect(scored: ScoredRequest) -> None:
        results.append(scored)

    pipeline = Pipeline(
        redis_client = fakeredis.aioredis.FakeRedis(decode_responses = True),
        rule_engine = RuleEngine(),
        on_result = collect,
        inference_engine = models,
        batch_size = BATCH_SIZE,
        feature_queue_size = N_REQUESTS,
    )

    async def release_when_queued() -> None:
        """
        Let the first model call return once every line is enriched
        """
        while pipeline.stats["enriched"] < N_REQUESTS:
            await asyncio.sleep(0.001)
        models.rest_is_queued.set()

    await pipeline.start()
    release = asyncio.create_task(release_when_queued())
    for i in range(N_REQUESTS):
        await pipeline.raw_queue.put(
            f"203.0.113.{i} - - [22/Dec/2026:15:00:00 +0000] "
            f'"GET /{"a" * i} HTTP/1.1" 200 150 "-" "curl/8.11.1"'
        )
    await pipeline.stop()
    await release
    return results, pipeline.stats


async def test_queued_requests_are_scored_in_batches() -> None:
    """
    Requests that queue up behind one model call share the next ones
    """
    models = RecordingModels()
    results, stats = await _score(models)

    assert models.loop_kept_running
    assert len(results) == stats["scored"] == N_REQUESTS
    assert models.batches == [1, 32, 32, 32, 3]


async def test_each_request_keeps_its_own_scores() -> None:
    """
    Results come out in order, each with the scores of its own row
    """
    results, _ = await _score(RecordingModels())

    for i, scored in enumerate(results):
        assert scored.entry.path == "/" + "a" * i
        assert scored.ml_scores is not None
        assert np.isclose(scored.ml_scores["rf"], (i + 1) / N_REQUESTS)
        assert scored.detection_mode == "hybrid"


async def test_failing_model_call_leaves_the_rule_scores() -> None:
    """
    A batch the models cannot score is scored by the rules, and does not name
    the models that failed
    """
    results, stats = await _score(BrokenModels())

    assert len(results) == N_REQUESTS
    assert {scored.detection_mode for scored in results} == {"rules"}
    assert {scored.model_version for scored in results} == {None}
    assert stats["inference_errors"] > 0
    assert stats["score_errors"] == 0
