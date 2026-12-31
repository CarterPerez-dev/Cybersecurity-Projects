"""
©AngelaMos | 2026
timing.py

Tells if the time of some work grows in step with its input

growth() runs the work for one input and for another that is four times as
large, and compares the fastest runs. Linear work gives about 4 and
quadratic work 16. LINEAR_LIMIT is 8. A busy machine can slow down any run,
so a result above it only counts after MOST_TURNS turns.

Key exports:
  growth() - how many times longer the larger input takes
  LINEAR_LIMIT - what the result has to stay below
  SIZE_FACTOR - how much larger the second input is

Connects to:
  test_registry.py, test_protocols.py, test_file_coverage.py - call growth()
  test_timing.py - checks that quadratic work is noticed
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
    fastest run of each counts, and too high a result gets more turns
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
