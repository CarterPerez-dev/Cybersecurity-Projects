"""
©AngelaMos | 2026
throttle.py

Slows a caller down to a steady rate once it has used up a burst

Every action costs a fixed slice of time. A caller may run ahead of the clock by
the length of the burst, and delay() says how long it has to wait beyond that.
The time is passed in, so the class never looks at a clock itself and the tests
can use any time they like.

Connects to:
  websocket_manager.py - each Connection has a Throttle and waits in pace()
  test_throttle.py - tests the burst, the rate and the pause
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
