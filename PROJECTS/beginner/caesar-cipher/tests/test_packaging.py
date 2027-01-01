"""
©AngelaMos | 2026
test_packaging.py

Tests for the metadata that PyPI turns into the project page

Tests:
  the published version matches caesar_cipher.__version__
  the page has a description and a license
  README links are full URLs or stay inside the page, because PyPI does not
    host the files next to it
  the Repository link leads to the directory that holds the package
  the Issues link leads to the issue tracker of the same repository

Connects to:
  pyproject.toml - source of the installed metadata
  README.md - published as the page description
  __init__.py - supplies __version__
"""

import re
from importlib.metadata import metadata
from pathlib import Path

import pytest

import caesar_cipher


PROJECT_ROOT = Path(__file__).resolve().parents[1]
METADATA = metadata("caesar-salad-cipher")
LINKS = dict(entry.split(", ", 1) for entry in METADATA.get_all("Project-URL", []))


@pytest.fixture
def repository_root() -> Path:
    """
    Find the repository around this project, or skip if it was copied somewhere else
    """
    for folder in PROJECT_ROOT.parents:
        if (folder / ".git").exists() and (folder / "PROJECTS").is_dir():
            return folder
    pytest.skip("needs a checkout of the whole repository")


def test_version_matches_the_module() -> None:
    """
    Confirms pyproject.toml and the package agree on the version
    """
    assert METADATA["Version"] == caesar_cipher.__version__


def test_page_has_a_description_and_a_license() -> None:
    """
    Confirms the README and an SPDX license reach the package metadata
    """
    assert METADATA["Description-Content-Type"] == "text/markdown"
    assert METADATA["License-Expression"] == "AGPL-3.0-or-later"


def test_readme_links_work_away_from_the_repository() -> None:
    """
    Confirms every README link is a full URL or points inside the page
    """
    readme = (PROJECT_ROOT / "README.md").read_text(encoding = "utf-8")
    targets = re.findall(r"\]\(([^)]+)\)", readme)
    assert [link for link in targets if not link.startswith(("https://", "#"))] == []


def test_repository_link_leads_to_the_package(repository_root: Path) -> None:
    """
    Confirms the Repository link names a directory that holds this package
    """
    _, _, path = LINKS["Repository"].partition("/tree/main/")
    assert (repository_root / path / "src" / "caesar_cipher").is_dir()


def test_issues_link_leads_to_the_same_repository() -> None:
    """
    Confirms the Issues link is the issue tracker of the repository itself
    """
    repository, _, _ = LINKS["Repository"].partition("/tree/")
    assert LINKS["Issues"] == f"{repository}/issues"
