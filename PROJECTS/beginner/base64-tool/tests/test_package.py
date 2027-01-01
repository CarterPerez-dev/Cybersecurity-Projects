"""
©AngelaMos | 2026
test_package.py

Tests for the metadata that b64tool is published with

Reads the metadata of the installed package. PyPI, pip, and license
scanners show the same fields.

Tests:
  TestMetadata - license, version

Connects to:
  pyproject.toml - the metadata under test
  LICENSE - the text that the metadata has to name
  __init__.py - imports __version__
"""

from importlib.metadata import metadata
from pathlib import Path

from base64_tool import __version__


LICENSE = Path(__file__).resolve().parents[1] / "LICENSE"


class TestMetadata:
    def test_license(self) -> None:
        """
        Checks that the package names the license of its LICENSE file and no other
        """
        title, version = LICENSE.read_text("utf-8").splitlines()[: 2]
        assert title.strip() == "GNU AFFERO GENERAL PUBLIC LICENSE"
        assert version.strip().startswith("Version 3,")
        package = metadata("b64tool")
        assert package["License-Expression"] == "AGPL-3.0-or-later"
        assert package.get_all("License-File") == ["LICENSE"]
        assert "License ::" not in str(package.get_all("Classifier"))

    def test_version(self) -> None:
        """
        Checks that --version and the package index show the same version
        """
        assert metadata("b64tool")["Version"] == __version__
