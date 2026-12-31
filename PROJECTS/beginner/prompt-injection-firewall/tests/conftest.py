"""
©AngelaMos | 2026
conftest.py

Moves the temporary files of the test suite out of /tmp

pytest puts tmp_path below /tmp by default, and some systems forbid running
programs from there. The installer and deployment tests write stand-in
programs into tmp_path and run them, so it goes to the user's cache folder,
unless PYTEST_DEBUG_TEMPROOT already names another place.

Connects to:
  test_installer.py - runs its stand-ins, and checks where its files are kept
  test_deployment.py - runs stand-ins for docker and uv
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
