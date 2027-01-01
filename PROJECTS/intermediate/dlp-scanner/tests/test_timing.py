"""
©AngelaMos | 2026
test_timing.py
"""

from tests.timing import LINEAR_LIMIT, growth


def test_a_cost_that_grows_with_the_square_is_over_the_limit() -> None:
    def compare_all(size: int) -> int:
        return sum(row > column for row in range(size) for column in range(size))

    assert growth(compare_all, 100) > LINEAR_LIMIT
