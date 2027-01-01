"""
©AngelaMos | 2026
conftest.py
"""

import os
from pathlib import Path


def pytest_configure() -> None:
    """
    Keep the files of the tests where programs may run, which /tmp may forbid
    """
    if "PYTEST_DEBUG_TEMPROOT" not in os.environ:
        cache = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache")
        cache.mkdir(parents = True, exist_ok = True)
        os.environ["PYTEST_DEBUG_TEMPROOT"] = str(cache)
