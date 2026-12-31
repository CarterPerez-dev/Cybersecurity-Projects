"""
©AngelaMos | 2026
test_docs.py

Tests that the README and the learn folder still match the code

The documents quote examples, names, and numbers that change with the code. A
name counts as real when it occurs in a source, a compose file, or .env.example.

Tests:
  Examples - none gives a pydantic model its fields by position, which would fail
  Names - private functions and constants that a document mentions
  Corpus - the numbers of attacks and benign inputs that are quoted
  Typing - pyproject.toml says that the package is typed, so py.typed is there

Connects to:
  README.md, learn/*.md - the documents under test
  runner.py - load_corpus(), which is counted
  context.py, policy.py, tools.py, verdict.py - the models an example can create
"""

import ast
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Final

import pytest
from pydantic import BaseModel

from bench.runner import load_corpus
from not_sandboxed import context, policy, tools, verdict


PROJECT: Final = Path(__file__).parents[1]
DOCS: Final = (
    "README.md",
    *(f"learn/{path.name}" for path in sorted(PROJECT.glob("learn/*.md")))
)
SOURCES: Final = (
    "src/**/*.py",
    "tests/**/*.py",
    "bench/*.py",
    "*compose.yml",
    ".env.example"
)
MODELS: Final = frozenset(
    name for module in (context, policy, tools, verdict)
    for name, value in vars(module).items()
    if isinstance(value, type) and issubclass(value, BaseModel)
)


def _python_blocks(document: str) -> Iterator[ast.AST]:
    """
    Parse the Python examples of a document and leave out what is only a fragment
    """
    blocks = re.findall(r"```python\n(.*?)```", (PROJECT / document).read_text(), re.S)
    for block in blocks:
        try:
            yield ast.parse(block)
        except SyntaxError:
            continue


def _calls_by_position(tree: ast.AST) -> Iterator[str]:
    """
    Find the calls that give a model its fields by position
    """
    for node in ast.walk(tree):
        if (isinstance(node,
                       ast.Call) and isinstance(node.func,
                                                ast.Name) and node.func.id in MODELS
                and node.args):
            yield ast.unparse(node)


@pytest.mark.parametrize("document", DOCS)
def test_no_example_passes_a_model_its_fields_by_position(document: str) -> None:
    wrong = [
        call for tree in _python_blocks(document) for call in _calls_by_position(tree)
    ]

    assert wrong == []


@pytest.mark.parametrize("document", DOCS)
def test_every_name_the_documents_use_exists(document: str) -> None:
    code = " ".join(
        path.read_text() for pattern in SOURCES for path in PROJECT.glob(pattern)
    )
    named = re.findall(
        r"(?<![\w|])(?:_[a-z]\w+|[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)\b",
        (PROJECT / document).read_text(),
    )

    missing = {name for name in named if not re.search(rf"\b{name}\b", code)}

    assert missing == set()


@pytest.mark.parametrize("document", DOCS)
def test_the_corpus_is_as_large_as_the_documents_say(document: str) -> None:
    attacks, benign = load_corpus()
    quoted = re.findall(
        r"\b(\d{3,}) (attacks|benign)\b",
        (PROJECT / document).read_text(),
    )

    assert set(quoted) <= {
        (str(len(attacks)),
         "attacks"),
        (str(len(benign)),
         "benign"),
    }


def test_a_package_that_says_it_is_typed_ships_the_marker() -> None:
    assert "Typing :: Typed" in (PROJECT / "pyproject.toml").read_text()
    assert (PROJECT / "src" / "not_sandboxed" / "py.typed").is_file()
