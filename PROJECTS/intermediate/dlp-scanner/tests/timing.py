"""
©AngelaMos | 2026
timing.py
"""

import math
import time
from collections.abc import Callable


FEWEST_TURNS = 3
MOST_TURNS = 20
SIZE_FACTOR = 4
LINEAR_LIMIT = SIZE_FACTOR**2 / 2


def growth(work: Callable[[int], object], size: int) -> float:
    """
    Tell how many times longer the work takes for an input four times as large

    That is about 4 if the cost is linear, and 16 if it grows with the square.
    Other programs can slow down any run, so both sizes take turns, only the
    fastest run of each counts, and too high a result gets more turns.
    """
    fastest = {size: math.inf, size * SIZE_FACTOR: math.inf}
    ratio = math.inf
    for turn in range(MOST_TURNS):
        if turn >= FEWEST_TURNS and ratio < LINEAR_LIMIT:
            break
        for length, best in fastest.items():
            started = time.process_time()
            work(length)
            fastest[length] = min(best, time.process_time() - started)
        ratio = fastest[size * SIZE_FACTOR] / fastest[size]
    return ratio
