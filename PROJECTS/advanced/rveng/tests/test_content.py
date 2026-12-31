"""
©AngelaMos | 2026
test_content.py

Tests for the shipped challenges, and for the texts that go with them

A revealed source must not answer another challenge, and a mission or a text in
config.ts must not answer any. A target is compared with its source only by the
strings in both, so another number or function name in source.c goes unnoticed.
The offset of the patch in 03-flip-the-gate is not checked either.

Tests:
  Answers - missing in all other sources and texts, and right in learn/
  Targets - have the strings of their source, and the text that is asked for
  Gates, patch - the comparison is with the answer, and only one edit is right
  site.webmanifest - names the app, and its icons exist

Connects to:
  store.py, app.py - load the challenges from CHALLENGES_ROOT
  challenge.py - grade(), which decides whether a word is an answer
  config.ts, 04-CHALLENGES.md, site.webmanifest - the texts under test
"""

import json
import re
from itertools import permutations, product
from pathlib import Path

import pytest
from rveng.api.app import CHALLENGES_ROOT
from rveng.api.store import load_challenge, load_store
from rveng.engine import strings
from rveng.engine.challenge import (
    Challenge,
    FoundValue,
    IdentifiedSymbol,
    PatchedBytes,
    grade,
)
from rveng.engine.disasm import disassemble_at
from rveng.engine.elf import ElfImage


ROOT = Path(__file__).resolve().parents[1]
PAGE_TEXTS = ROOT / "frontend" / "src" / "config.ts"
PUBLIC = ROOT / "frontend" / "public"
WEB_MANIFEST = PUBLIC / "assets" / "site.webmanifest"
ANSWER_KEY = ROOT / "learn" / "04-CHALLENGES.md"

WORD = re.compile(r"\w+")
STRING_LITERAL = re.compile(r'"([^"\\]+)[^"]*"')
PRINTED_ANSWER = re.compile(
    r"^## (\d\d): .*?^Answer: `([^`]+)`",
    re.MULTILINE | re.DOTALL
)


@pytest.fixture(scope = "module")
def shipped() -> list[Challenge]:
    """
    The challenges that ship with rveng
    """
    return load_store(CHALLENGES_ROOT).list()


def _answers_in(text: str, challenge: Challenge) -> list[str]:
    """
    List the words of a text that would solve the challenge
    """
    return [word for word in WORD.findall(text) if grade(challenge, word).correct]


def test_revealed_source_answers_no_other_challenge(shipped: list[Challenge]):
    for solved, other in permutations(shipped, 2):
        assert _answers_in(solved.source, other) == [], (solved.id, other.id)


def test_no_mission_contains_an_answer(shipped: list[Challenge]):
    for shown, other in product(shipped, repeat = 2):
        assert _answers_in(shown.mission, other) == [], (shown.id, other.id)


def test_page_texts_contain_no_answer(shipped: list[Challenge]):
    texts = PAGE_TEXTS.read_text()
    for challenge in shipped:
        assert _answers_in(texts, challenge) == [], challenge.id


def test_web_manifest_names_the_app_and_icons_that_exist():
    manifest = json.loads(WEB_MANIFEST.read_text())
    assert manifest["name"] == manifest["short_name"] == "rveng"
    assert manifest["icons"]
    for icon in manifest["icons"]:
        assert (PUBLIC / icon["src"].removeprefix("/")).is_file(), icon["src"]


@pytest.mark.parametrize("equivalent", ["6690", "eb00"])
def test_patch_mission_names_the_one_edit_that_is_accepted(
    shipped: list[Challenge],
    equivalent: str
):
    flip = next(c for c in shipped if isinstance(c.answer, PatchedBytes))
    assert not grade(flip, equivalent).correct
    assert "one-byte NOP" in flip.mission


def test_target_was_built_from_the_source_it_reveals(shipped: list[Challenge]):
    for challenge in shipped:
        literals = STRING_LITERAL.findall(challenge.source)
        assert literals, challenge.id
        for literal in literals:
            assert literal.encode() in challenge.binary, (challenge.id, literal)


def test_text_answers_can_be_read_from_their_binary(shipped: list[Challenge]):
    for challenge in shipped:
        match challenge.answer:
            case FoundValue(expected = str() as text):
                assert strings.find(challenge.binary, text), challenge.id
            case IdentifiedSymbol(name = name):
                assert ElfImage(challenge.binary).symbol(name), challenge.id
            case _:
                pass


@pytest.mark.parametrize("cid", ["05-find-the-gate", "06-stripped-gate"])
def test_gate_compares_against_the_answer(cid: str):
    challenge = load_challenge(CHALLENGES_ROOT / cid)
    assert challenge.gate is not None
    gate = disassemble_at(ElfImage(challenge.binary), challenge.gate)[0]
    assert gate.is_compare
    assert grade(challenge, str(gate.immediate)).correct


def test_answers_printed_in_learn_are_graded_correct(shipped: list[Challenge]):
    printed = dict(PRINTED_ANSWER.findall(ANSWER_KEY.read_text()))
    for challenge in shipped:
        answer = printed[challenge.id[: 2]]
        assert grade(challenge, answer).correct, (challenge.id, answer)
