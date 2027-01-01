"""
©AngelaMos | 2026
test_documentation.py

Tests that the README and the learn pages describe this code

GETTING-STARTED.md builds a smaller project of its own. Its backend files
are copied out of the page into an empty folder, and their tests are run.

Tests:
  Links and just recipes lead somewhere, and so do paths outside the tutorial
  Tables, indexes and the claims of the access token match the code
  The backend of the tutorial passes its own tests
  The API document names the license of the project

Connects to:
  README.md, DEMO.md and the pages in learn - under test
  Base.py, security.py, factory.py - tables, access token, API document
  justfile - its recipes
"""

import json
import os
import re
import site
import subprocess
import sys
from pathlib import Path
from uuid import uuid4

import pytest
from sqlalchemy.dialects import postgresql

from core.Base import Base
from core.security import create_access_token, decode_access_token
from factory import create_app


PROJECT_ROOT = Path(__file__).resolve().parents[3]

PAGES = sorted([*PROJECT_ROOT.glob("*.md"), *PROJECT_ROOT.glob("learn/*.md")])

TUTORIAL = "GETTING-STARTED.md"
PAGES_ABOUT_THE_CODE = [page for page in PAGES if page.name != TUTORIAL]

TABLES = sorted(Base.metadata.tables)

CODE_BLOCK = re.compile(r"^```.*?^```", re.MULTILINE | re.DOTALL)
HEADING = re.compile(r"^#+ (.+)$", re.MULTILINE)
PUNCTUATION = re.compile(r"[^\w -]")
RELATIVE_LINK = re.compile(r"\]\((?!https?:)([^)#]*)#?([^)]*)\)")
PROJECT_PATH = re.compile(r"(?<![\w/])(?:backend|frontend|infra|learn)/[\w./\[\]-]*\w")
JUST_RECIPE = re.compile(r"(?:^|`|\"|&& )just ([a-z][a-z-]*)", re.MULTILINE)
JSON_COMMENT = re.compile(r"//.*")
TOKEN_PAYLOAD = re.compile(
    r"^```json\n(\{\n  \"sub\".*?\})\n```",
    re.MULTILINE | re.DOTALL
)
CREATE_TABLE = re.compile(
    r"^CREATE TABLE (\w+) \(\n(.*?)\n\);",
    re.MULTILINE | re.DOTALL
)
CREATE_INDEX = re.compile(r"^CREATE (?:UNIQUE )?INDEX (\w+) ON", re.MULTILINE)
TUTORIAL_FILE = re.compile(
    r"^\*\*(backend/[\w./-]+):\*\*\n\n```\w+\n(.*?)^```",
    re.MULTILINE | re.DOTALL,
)

pytestmark = pytest.mark.skipif(
    not (PROJECT_ROOT / "README.md").is_file(),
    reason = "the documentation is not here, the dev container only has backend/",
)


def prose(page: Path) -> str:
    """
    Text of a page without its code blocks
    """
    return CODE_BLOCK.sub("", page.read_text())


def anchor_of(heading: str) -> str:
    """
    Anchor that GitHub generates for a heading
    """
    return PUNCTUATION.sub("", heading.lower()).replace(" ", "-")


def is_dead(page: Path, target: str, anchor: str) -> bool:
    """
    Check if a link on a page names a file or a heading that does not exist
    """
    linked = page.parent / target if target else page
    if not linked.exists():
        return True
    return anchor != "" and anchor not in map(anchor_of, HEADING.findall(prose(linked)))


def database_page() -> str:
    """
    The page that describes the schema
    """
    return (PROJECT_ROOT / "learn" / "DATABASE.md").read_text()


def test_api_document_names_the_license_of_the_project() -> None:
    """
    Whoever reuses the code finds the same terms in both places
    """
    license_text = (PROJECT_ROOT / "LICENSE").read_text()

    assert create_app().openapi()["info"]["license"]["name"] == "AGPL-3.0"
    assert "GNU AFFERO GENERAL PUBLIC LICENSE" in license_text


@pytest.mark.parametrize("page", PAGES, ids = lambda page: page.name)
def test_every_relative_link_leads_somewhere(page: Path) -> None:
    """
    Linked files and headings exist
    """
    links = RELATIVE_LINK.findall(prose(page))

    assert links
    assert [link for link in links if is_dead(page, *link)] == []


@pytest.mark.parametrize("page", PAGES_ABOUT_THE_CODE, ids = lambda page: page.name)
def test_every_path_leads_somewhere(page: Path) -> None:
    """
    A reader can open each file that a page or one of its samples names
    """
    paths = set(PROJECT_PATH.findall(page.read_text()))

    assert [path for path in paths if not (PROJECT_ROOT / path).exists()] == []


@pytest.mark.parametrize("page", PAGES, ids = lambda page: page.name)
def test_every_recipe_exists(page: Path) -> None:
    """
    Each command that starts with just is in the justfile
    """
    justfile = (PROJECT_ROOT / "justfile").read_text()
    recipes = set(re.findall(r"^([a-z][\w-]*)[^:=\n]*:(?!=)", justfile, re.MULTILINE))

    assert set(JUST_RECIPE.findall(page.read_text())) <= recipes


@pytest.mark.parametrize("name", TABLES)
def test_documented_table_is_the_real_one(name: str) -> None:
    """
    Columns have the same names, types and need for a value as in the models
    """
    tables = dict(CREATE_TABLE.findall(database_page()))
    documented = dict(line.split(maxsplit = 1) for line in tables[name].splitlines())

    columns = Base.metadata.tables[name].columns
    assert documented.keys() == set(columns.keys())
    for column in columns:
        kind = column.type.compile(postgresql.dialect())
        definition = documented[column.name].upper()
        is_required = "NOT NULL" in definition or "PRIMARY KEY" in definition
        assert definition.replace("TIMESTAMPTZ",
                                  "TIMESTAMP WITH TIME ZONE").startswith(kind.upper())
        assert is_required is not column.nullable


def test_documented_indexes_are_the_real_ones() -> None:
    """
    No index is missing from the page, and none is made up
    """
    indexes = {
        index.name
        for table in Base.metadata.tables.values()
        for index in table.indexes
    }

    assert set(CREATE_INDEX.findall(database_page())) == indexes


def test_documented_access_token_has_the_real_claims() -> None:
    """
    Nobody looks for a claim that is not there
    """
    page = (PROJECT_ROOT / "learn" / "SECURITY.md").read_text()
    [payload] = TOKEN_PAYLOAD.findall(page)

    claims = decode_access_token(create_access_token(uuid4(), 0))
    assert json.loads(JSON_COMMENT.sub("", payload)).keys() == claims.keys()


def test_tutorial_backend_works_as_written(tmp_path: Path) -> None:
    """
    Somebody who copies every file gets an API that passes the tests of the tutorial

    -S skips the .pth file that links this project into the environment. Neither app
    folder has an __init__.py, so Python would merge the two into one package
    """
    page = (PROJECT_ROOT / "learn" / TUTORIAL).read_text()
    for name, content in TUTORIAL_FILE.findall(page):
        file = tmp_path / name
        file.parent.mkdir(parents = True, exist_ok = True)
        file.write_text(content)

    result = subprocess.run(
        [sys.executable,
         "-S",
         "-m",
         "pytest",
         "-p",
         "no:cacheprovider"],
        cwd = tmp_path / "backend",
        env = {
            "PATH": os.environ["PATH"],
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONPATH": os.pathsep.join(site.getsitepackages()),
        },
        capture_output = True,
        text = True,
        check = False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
