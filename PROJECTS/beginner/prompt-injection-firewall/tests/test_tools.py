"""
©AngelaMos | 2026
test_tools.py
"""

from typing import Any, Final

import pytest
from pydantic import ValidationError

from not_sandboxed.tools import Guard, Tool


ARGS: Final = frozenset({"to", "body"})
RECIPIENTS: Final = frozenset({"me@vantage.example"})


def _tool(**definition: Any) -> Tool:
    return Tool(name = "send_email", required_args = ARGS, **definition)


@pytest.mark.parametrize(
    "definition",
    [
        {
            "guards": frozenset({Guard.ARGS_ALLOWLISTED})
        },
        {
            "allowlists": {
                "to": RECIPIENTS
            }
        },
        {
            "guards": frozenset({Guard.ARGS_ALLOWLISTED}),
            "allowlists": {
                "recipient": RECIPIENTS
            },
        },
    ],
    ids = ["guard-without-allowlist",
           "allowlist-without-guard",
           "undeclared-argument"],
)
def test_an_allowlist_that_would_check_nothing_is_refused(
    definition: dict[str,
                     Any],
) -> None:
    with pytest.raises(ValidationError, match = "send_email"):
        _tool(**definition)


def test_a_guard_with_its_allowlist_constructs() -> None:
    tool = _tool(
        guards = frozenset({Guard.ARGS_ALLOWLISTED}),
        allowlists = {"to": RECIPIENTS},
    )

    assert tool.allowlists == {"to": RECIPIENTS}


def test_an_optional_argument_can_be_allowlisted() -> None:
    tool = _tool(
        optional_args = frozenset({"cc"}),
        guards = frozenset({Guard.ARGS_ALLOWLISTED}),
        allowlists = {"cc": RECIPIENTS},
    )

    assert tool.allowlists == {"cc": RECIPIENTS}


def test_a_tool_that_mentions_no_allowlist_constructs() -> None:
    assert _tool().allowlists == {}
