"""
ⒸAngelaMos | 2025
__init__.py

Algorithm subpackage with factory function

Provides create_algorithm() which maps an Algorithm enum value
to the corresponding implementation class. A name that no algorithm
has is an error, because another one would limit in its place.
Re-exports all three algorithm classes for direct import.

Key exports:
  create_algorithm() - factory that builds algorithm instances
  FixedWindowAlgorithm, SlidingWindowAlgorithm, TokenBucketAlgorithm

Connects to:
  base.py - re-exports BaseAlgorithm, StorageAlgorithm
  fixed_window.py - re-exports FixedWindowAlgorithm
  sliding_window.py - re-exports SlidingWindowAlgorithm
  token_bucket.py - re-exports TokenBucketAlgorithm
"""

from fastapi_420.algorithms.base import BaseAlgorithm, StorageAlgorithm
from fastapi_420.algorithms.fixed_window import FixedWindowAlgorithm
from fastapi_420.algorithms.sliding_window import SlidingWindowAlgorithm
from fastapi_420.algorithms.token_bucket import TokenBucketAlgorithm
from fastapi_420.types import Algorithm


def create_algorithm(algorithm_type: Algorithm | str) -> BaseAlgorithm:
    """
    Factory function to create appropriate algorithm instance
    """
    algorithm_map: dict[Algorithm,
                        type[BaseAlgorithm]] = {
                            Algorithm.SLIDING_WINDOW: SlidingWindowAlgorithm,
                            Algorithm.TOKEN_BUCKET: TokenBucketAlgorithm,
                            Algorithm.FIXED_WINDOW: FixedWindowAlgorithm,
                        }

    return algorithm_map[Algorithm(algorithm_type)]()


__all__ = [
    "BaseAlgorithm",
    "FixedWindowAlgorithm",
    "SlidingWindowAlgorithm",
    "StorageAlgorithm",
    "TokenBucketAlgorithm",
    "create_algorithm",
]
