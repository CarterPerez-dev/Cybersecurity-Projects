"""
©AngelaMos | 2026
timing.py
"""

import time
from collections.abc import Callable


REPEATS = 3
SIZE_FACTOR = 4
LINEAR_LIMIT = SIZE_FACTOR**2 / 2


def growth(work: Callable[[int], object], size: int) -> float:
    """
    Tell how many times longer the work takes for an input four times as large

    That is about 4 if the cost is linear, and 16 if it grows with the square.
    Other programs can slow down any run, so both sizes take turns and only the
    fastest run of each counts.
    """
    timings: dict[int, list[float]] = {size: [], size * SIZE_FACTOR: []}
    for _ in range(REPEATS):
        for length, seconds in timings.items():
            started = time.process_time()
            work(length)
            seconds.append(time.process_time() - started)

    small, large = map(min, timings.values())
    return large / small
