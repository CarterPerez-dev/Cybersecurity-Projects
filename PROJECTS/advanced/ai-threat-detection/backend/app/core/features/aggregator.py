"""
©AngelaMos | 2026
aggregator.py

Per-IP sliding window feature aggregator backed by Redis
sorted sets

WindowAggregator.record_and_aggregate records each request
into 7 Redis sorted sets (requests, paths, statuses, UAs,
sizes, methods, depths) keyed by IP, trims entries older
than KEY_TTL (900s), and reads the client's window back in a
single pipelined round-trip. Members are MD5-hashed for
deduplication where needed

ClientWindow turns what was read into the 12 windowed
features: req_count at 1m/5m/10m windows, error_rate_5m
(4xx/5xx ratio), unique_paths_5m, unique_uas_10m, method_
entropy_5m (Shannon), avg_response_size_5m, status_diversity_
5m (distinct codes), path_depth_variance_5m, and inter_
request_time mean/std in ms. Counts are exact. Everything
else is computed from the latest MAX_WINDOW_MEMBERS requests,
so one busy client cannot make its own requests, and with them
the whole pipeline, slower and slower. Training data goes
through the same class, which keeps its features identical to
the ones the pipeline produces. of_one_request stands in for
the window while Redis cannot be read. Zeros would not do: no
request in the training data has them, and a retrain on
attacks stored during an outage would teach the models that
zeros mean an attack

Connects to:
  core/ingestion/
    pipeline         - called in feature_worker stage
  core/features/
    mappings         - WINDOWED_FEATURE_NAMES defines the
                        12 windowed feature keys
  ml/sessions        - ClientWindow for training rows
"""

import hashlib
import math
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from itertools import pairwise

import redis.asyncio as aioredis


WINDOW_1M = 60
WINDOW_5M = 300
WINDOW_10M = 600
KEY_TTL = 900
MAX_WINDOW_MEMBERS = 500

_READS_PER_REQUEST = 10


@dataclass(frozen = True, slots = True)
class ClientWindow:
    """
    What one client did recently, ending with its current request
    """

    req_count_1m: int
    req_count_5m: int
    req_count_10m: int
    unique_paths_5m: int
    unique_uas_10m: int
    statuses_5m: Sequence[int]
    sizes_5m: Sequence[int]
    methods_5m: Sequence[str]
    depths_5m: Sequence[int]
    timestamps_10m: Sequence[float]

    @classmethod
    def of_one_request(
        cls,
        path_depth: int,
        method: str,
        status_code: int,
        response_size: int,
        timestamp: float,
    ) -> ClientWindow:
        """
        The window of a client that has sent nothing else
        """
        return cls(
            req_count_1m = 1,
            req_count_5m = 1,
            req_count_10m = 1,
            unique_paths_5m = 1,
            unique_uas_10m = 1,
            statuses_5m = [status_code],
            sizes_5m = [response_size],
            methods_5m = [method],
            depths_5m = [path_depth],
            timestamps_10m = [timestamp],
        )

    def features(self) -> dict[str, float]:
        """
        Compute the 12 windowed features
        """
        gaps_ms = [
            (later - earlier) * 1000
            for earlier, later in pairwise(sorted(self.timestamps_10m))
        ]
        return {
            "req_count_1m": float(self.req_count_1m),
            "req_count_5m": float(self.req_count_5m),
            "req_count_10m": float(self.req_count_10m),
            "error_rate_5m": _mean([status >= 400 for status in self.statuses_5m]),
            "unique_paths_5m": float(self.unique_paths_5m),
            "unique_uas_10m": float(self.unique_uas_10m),
            "method_entropy_5m": _entropy(self.methods_5m),
            "avg_response_size_5m": _mean(self.sizes_5m),
            "status_diversity_5m": float(len(set(self.statuses_5m))),
            "path_depth_variance_5m": _variance(self.depths_5m),
            "inter_request_time_mean": _mean(gaps_ms),
            "inter_request_time_std": math.sqrt(_variance(gaps_ms)),
        }


class WindowAggregator:
    """
    Per-IP sliding window feature aggregator backed by Redis sorted sets.
    """
    def __init__(self, redis_client: aioredis.Redis[str]) -> None:
        self._redis = redis_client

    async def record_and_aggregate(
        self,
        ip: str,
        request_id: str,
        path: str,
        path_depth: int,
        method: str,
        status_code: int,
        user_agent: str,
        response_size: int,
        timestamp: float,
    ) -> dict[str,
              float]:
        """
        Record a request into Redis sorted sets and return all 12
        per-IP windowed features.
        """
        members = {
            "requests": request_id,
            "paths": _hash_member(path),
            "statuses": f"{status_code}:{request_id}",
            "uas": _hash_member(user_agent),
            "sizes": f"{response_size}:{request_id}",
            "methods": f"{method}:{request_id}",
            "depths": f"{path_depth}:{request_id}",
        }
        keys = {name: f"ip:{ip}:{name}" for name in members}

        pipe = self._redis.pipeline()
        for name, member in members.items():
            pipe.zadd(keys[name], {member: timestamp})
            pipe.zremrangebyscore(keys[name], "-inf", timestamp - KEY_TTL)
            pipe.expire(keys[name], KEY_TTL)

        since_5m = timestamp - WINDOW_5M
        since_10m = timestamp - WINDOW_10M
        pipe.zcount(keys["requests"], timestamp - WINDOW_1M, "+inf")
        pipe.zcount(keys["requests"], since_5m, "+inf")
        pipe.zcount(keys["requests"], since_10m, "+inf")
        pipe.zcount(keys["paths"], since_5m, "+inf")
        pipe.zcount(keys["uas"], since_10m, "+inf")
        for name in ("statuses", "sizes", "methods", "depths"):
            pipe.zrevrangebyscore(
                keys[name],
                "+inf",
                since_5m,
                start = 0,
                num = MAX_WINDOW_MEMBERS,
            )
        pipe.zrevrangebyscore(
            keys["requests"],
            "+inf",
            since_10m,
            start = 0,
            num = MAX_WINDOW_MEMBERS,
            withscores = True,
        )

        replies = (await pipe.execute())[-_READS_PER_REQUEST :]
        count_1m, count_5m, count_10m, paths_5m, uas_10m = replies[: 5]
        statuses, sizes, methods, depths, requests = replies[5 :]

        return ClientWindow(
            req_count_1m = count_1m,
            req_count_5m = count_5m,
            req_count_10m = count_10m,
            unique_paths_5m = paths_5m,
            unique_uas_10m = uas_10m,
            statuses_5m = [int(value) for value in _values(statuses)],
            sizes_5m = [int(value) for value in _values(sizes)],
            methods_5m = _values(methods),
            depths_5m = [int(value) for value in _values(depths)],
            timestamps_10m = [score for _, score in requests],
        ).features()


def _hash_member(value: str) -> str:
    """
    Produce a compact 16-char hex digest for sorted set deduplication.
    """
    return hashlib.md5(value.encode(), usedforsecurity = False).hexdigest()[: 16]


def _values(members: list[str]) -> list[str]:
    """
    The value part of value:request_id members
    """
    return [member.rpartition(":")[0] for member in members]


def _mean(values: Sequence[float]) -> float:
    """
    Arithmetic mean, or 0 without values
    """
    return sum(values) / len(values) if values else 0.0


def _variance(values: Sequence[float]) -> float:
    """
    Population variance, or 0 without values
    """
    mean = _mean(values)
    return _mean([(value - mean)**2 for value in values])


def _entropy(values: Sequence[str]) -> float:
    """
    Shannon entropy of the distribution of values
    """
    total = len(values)
    return -sum((n / total) * math.log2(n / total) for n in Counter(values).values())
