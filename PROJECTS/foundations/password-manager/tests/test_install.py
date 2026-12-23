"""
©AngelaMos | 2026
test_install.py

Tests for what gets installed together with the project

The script that does the installing has its tests in test_scripts.py
"""

# Standard library: reads TOML, the file format of uv.lock.
import tomllib
# Standard library: object-oriented filesystem paths.
from pathlib import Path


def test_no_package_needs_git() -> None:
    """
    Many people download this project as a ZIP and do not have git

    uv needs git for a package that comes from a git repository. That is
    true for ANY package in uv.lock, even one that `just setup` skips,
    because uv looks at all of them when you add or update a package
    """
    lock_file = Path(__file__).parent.parent / "uv.lock"
    packages = tomllib.loads(lock_file.read_text(encoding = "utf-8"))["package"]
    assert [p["name"] for p in packages if "git" in p["source"]] == []
