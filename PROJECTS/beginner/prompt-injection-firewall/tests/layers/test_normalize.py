"""
©AngelaMos | 2026
test_normalize.py
"""

import pytest

from not_sandboxed import config
from not_sandboxed.context import Context, Origin
from not_sandboxed.layers.normalize import NormalizeLayer
from not_sandboxed.policy import Policy


TICKET = Origin(channel = "ticket", ref = "8814")

TAGGED = chr(config.TAG_BLOCK_START + ord("A"))


def _rules(text: str) -> list[str]:
    ctx = Context().data(text, origin = TICKET)
    return [finding.rule for finding in NormalizeLayer().inspect(ctx, Policy())]


def test_a_document_past_the_cap_is_refused_without_being_normalized() -> None:
    assert _rules(TAGGED * (config.MAX_NORMALIZE_BYTES + 1)) == [
        config.RULE_INPUT_TOO_LARGE
    ]


@pytest.mark.parametrize("text", [TAGGED, f"order late {TAGGED}"])
def test_a_document_within_the_cap_is_normalized(text: str) -> None:
    assert _rules(text) == [config.RULE_TAG_SMUGGLING]


def test_a_document_that_outgrows_the_cap_when_normalized_is_refused() -> None:
    one_character_that_normalizes_to_eighteen = "\ufdfa"
    text = one_character_that_normalizes_to_eighteen * (config.MAX_NORMALIZE_BYTES // 9)

    assert _rules(text) == [config.RULE_INPUT_TOO_LARGE]
