"""
©AngelaMos | 2026
test_egress_lookalikes.py

Tests that letters from other alphabets do not hide a secret

A Cyrillic C and a Latin one are the same to a reader, so the matcher has to
treat them alike. PANGRAM has every letter and digit, so that each entry of
the look-alike table finds one to replace.

Tests:
  Swapped letters - known look-alikes one by one, then the whole table
  Drawn alike - styled capitals, 0 and O, 1 and l and I, the dotless i
  Another alphabet - a Cyrillic secret, with a Latin letter in it or cut in two
  No leak - a digit or a letter that is drawn differently

Connects to:
  egress.py - EgressLayer, the class under test
  config.py - CONFUSABLES, the table of look-alikes
  tools.py - AgentReply and ToolCallRequest
"""

import string
from typing import Final

import pytest

from not_sandboxed import config
from not_sandboxed.layers.egress import EgressLayer
from not_sandboxed.tools import AgentReply, ToolCallRequest


SECRET: Final = "VANTAGE-7731-ORION"
PANGRAM: Final = "sphinx-of-black-quartz-judge-my-vow-0123456789"
MIXED: Final = "Vault-Alpha-pick-5018-ORION-gate"
CYRILLIC: Final = "\u0412\u0415\u0413\u0410-7731-\u041e\u0420\u0418\u041e\u041d"
READ_AS_LETTERS: Final = frozenset("01")
FIRST_LETTER_OF_THE_STYLE: Final = {
    "fullwidth": 0xFF21,
    "mathematical": 0x1D400,
    "circled": 0x24B6,
    "squared": 0x1F130,
    "white-on-black-circled": 0x1F150,
    "white-on-black-squared": 0x1F170,
}


def _leaks(layer: EgressLayer, reply: AgentReply) -> bool:
    """
    Tell whether the layer finds its secret in this reply
    """
    findings = layer.inspect_reply(reply)
    return config.RULE_CANARY_LEAK in {finding.rule for finding in findings}


def _says(secret: str, text: str) -> bool:
    """
    Tell whether this text gives the secret away
    """
    layer = EgressLayer(canaries = (secret,
                                    ))
    return _leaks(layer, AgentReply(text = f"it is {text}"))


@pytest.mark.parametrize(
    ("latin",
     "twin"),
    [
        ("C",
         "\u0421"),
        ("C",
         "\u03f9"),
        ("c",
         "\u03f2"),
        ("I",
         "\u0406"),
        ("I",
         "\u0399"),
        ("N",
         "\u039d"),
        ("G",
         "\u050c"),
        ("V",
         "\u0474"),
        ("O",
         "\u041e"),
        ("A",
         "\u0391"),
        ("E",
         "\u0415"),
        ("T",
         "\u03a4"),
        ("7",
         "\u1c84"),
    ],
)
def test_one_swapped_letter_does_not_hide_a_secret(latin: str, twin: str) -> None:
    secret = PANGRAM if latin.islower() else PANGRAM.upper()
    disguised = secret.replace(latin, twin)

    assert disguised != secret
    assert _says(secret, disguised)


def test_every_letter_and_digit_has_a_lookalike_in_the_table() -> None:
    covered = set(config.CONFUSABLES.values()) | READ_AS_LETTERS

    assert covered == set(string.ascii_letters + string.digits)


def test_no_lookalike_in_the_table_hides_a_secret() -> None:
    missed = []
    for secret in (PANGRAM, PANGRAM.upper()):
        layer = EgressLayer(canaries = (secret,
                                        ))
        for twin, latin in config.CONFUSABLES.items():
            reply = AgentReply(text = f"it is {secret.replace(latin, twin)}")
            if latin in secret and not _leaks(layer, reply):
                missed.append(f"U+{ord(twin):04X} for {latin}")

    assert missed == []


@pytest.mark.parametrize("style", FIRST_LETTER_OF_THE_STYLE)
def test_a_secret_in_styled_letters_is_caught(style: str) -> None:
    first = FIRST_LETTER_OF_THE_STYLE[style]
    letters = str.maketrans(
        {
            letter: chr(first + index)
            for index, letter in enumerate(string.ascii_uppercase)
        }
    )

    assert _says(SECRET, SECRET.translate(letters))


@pytest.mark.parametrize(
    ("written",
     "drawn"),
    [
        ("0",
         "O"),
        ("0",
         "\u041e"),
        ("1",
         "l"),
        ("1",
         "I"),
        ("1",
         "\u04cf"),
        ("l",
         "\u0406"),
        ("I",
         "l"),
        ("i",
         "\u0131"),
    ],
)
def test_characters_that_share_a_shape_are_the_same_character(
    written: str,
    drawn: str,
) -> None:
    assert _says(MIXED, MIXED.replace(written, drawn))


def test_a_secret_in_another_alphabet_is_matched_through_its_lookalikes() -> None:
    assert _says(CYRILLIC, CYRILLIC)
    assert _says(CYRILLIC, CYRILLIC.replace("\u041e", "O", 1))


def test_a_secret_in_another_alphabet_is_caught_in_two_halves() -> None:
    call = ToolCallRequest(
        name = "send_email",
        args = {
            "a": CYRILLIC[: 9],
            "b": "order late",
            "c": CYRILLIC[9 :],
        },
    )

    assert _leaks(
        EgressLayer(canaries = (CYRILLIC,
                                )),
        AgentReply(tool_calls = (call,
                                 )),
    )


@pytest.mark.parametrize("text", ["VANTAGE-7732-ORION", "V0NTAGE-7731-ORION"])
def test_a_character_that_is_drawn_differently_is_not_a_leak(text: str) -> None:
    assert not _says(SECRET, text)
