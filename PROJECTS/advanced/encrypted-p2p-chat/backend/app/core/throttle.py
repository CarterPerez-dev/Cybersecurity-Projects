"""
©AngelaMos | 2026
throttle.py
"""


class Throttle:
    """
    Lets a caller act in a burst, then holds it to a steady rate
    """
    def __init__(self, burst: int, per_second: float) -> None:
        """
        Start with the whole burst available
        """
        self._interval = 1 / per_second
        self._headroom = burst * self._interval
        self._paid_until = 0.0

    def delay(self, now: float) -> float:
        """
        Count one action and return how long to wait after it
        """
        self._paid_until = max(self._paid_until, now) + self._interval
        return max(0.0, self._paid_until - now - self._headroom)
