"""
©AngelaMos | 2026
test_smoke.py

Tests that the package can be imported and has a version
"""

import not_sandboxed


def test_package_imports() -> None:
    assert not_sandboxed.__version__
