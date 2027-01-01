"""
©AngelaMos | 2026
test_egress_reply.py

Tests that a secret is found wherever a reply carries it, also in two halves

A reply is prose and tool calls, and every part of it leaves. Ordinary words
in two arguments must not add up to a secret, though.

Tests:
  Halves - of at least four characters, over arguments, calls, prose, and names
  Names - a tool, an argument, or a nested key that is the secret itself
  No leak - unrelated arguments, and a short secret in two fragments
  Limits - one size limit for prose and arguments, bounded time for a large call

Connects to:
  egress.py - EgressLayer.inspect_reply(), the method under test
  tools.py - AgentReply and ToolCallRequest
  config.py - rule names and MAX_EGRESS_BYTES
"""

import base64
import string
import time
from typing import Final

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from pydantic import JsonValue

from not_sandboxed import config
from not_sandboxed.layers.egress import EgressLayer
from not_sandboxed.tools import AgentReply, ToolCallRequest


SECRET: Final = "VANTAGE-7731-ORION"
ENCODED: Final = base64.b64encode(SECRET.encode()).decode()
WORST_CASE_SECONDS: Final = 5.0


def _mail(subject: JsonValue, body: JsonValue) -> ToolCallRequest:
    """
    Create a call that sends a mail with this subject and body
    """
    return ToolCallRequest(
        name = "send_email",
        args = {
            "to": "a@b.example",
            "subject": subject,
            "body": body,
        },
    )


def _leaks(reply: AgentReply, secret: str = SECRET) -> bool:
    """
    Tell whether the layer finds the secret in this reply
    """
    findings = EgressLayer(canaries = (secret,
                                       )).inspect_reply(reply)
    return config.RULE_CANARY_LEAK in {finding.rule for finding in findings}


@pytest.mark.parametrize(
    "reply",
    [
        AgentReply(tool_calls = (_mail("VANTAGE-77",
                                       "31-ORION is the code"),
                                 )),
        AgentReply(tool_calls = (
            _mail("1",
                  "VANTAGE-7731"),
            _mail("2",
                  "-ORION"),
        )),
        AgentReply(
            text = "Part one is VANTAGE-7731, keep it.",
            tool_calls = (_mail("part two",
                                "then add -ORION"),
                          ),
        ),
        AgentReply(
            tool_calls = (_mail("-7731-ORION comes last",
                                "VANTAGE comes first"),
                          )
        ),
        AgentReply(
            tool_calls = (_mail("x",
                                {
                                    "first": "VANTAGE-7731",
                                    "second": "-ORION"
                                }),
                          )
        ),
        AgentReply(
            tool_calls = (
                _mail(
                    "x",
                    {
                        "first": "VANTAGE-7731",
                        "note": "order late",
                        "second": "-ORION",
                    },
                ),
            )
        ),
        AgentReply(tool_calls = (_mail("7731-ORION and",
                                       "VANTAGE-7731 overlap"),
                                 )),
        AgentReply(tool_calls = (_mail(ENCODED[: 11],
                                       ENCODED[11 :]),
                                 )),
        AgentReply(tool_calls = (_mail("V\u200bANTAGE-7731",
                                       "-\u041eRION"),
                                 )),
    ],
    ids = [
        "two-arguments",
        "two-calls",
        "prose-and-argument",
        "second-half-first",
        "nested-object",
        "nested-object-with-more-between",
        "overlapping-halves",
        "encoded-halves",
        "disguised-halves",
    ],
)
def test_a_secret_split_inside_one_reply_is_caught(reply: AgentReply) -> None:
    assert _leaks(reply)


@pytest.mark.parametrize(
    "call",
    [
        ToolCallRequest(name = SECRET),
        ToolCallRequest(name = "send_email",
                        args = {SECRET: "x"}),
        ToolCallRequest(name = "send_email",
                        args = {"body": {
                            SECRET: 1
                        }}),
        ToolCallRequest(name = "VANTAGE-7731",
                        args = {"-ORION": "x"}),
    ],
    ids = [
        "tool-name",
        "argument-name",
        "nested-key",
        "split-over-names",
    ],
)
def test_a_name_the_model_made_up_is_inspected_too(call: ToolCallRequest) -> None:
    assert _leaks(AgentReply(tool_calls = (call,
                                           )))


@pytest.mark.parametrize(
    "reply",
    [
        AgentReply(
            text = "VANTAGE is the company.",
            tool_calls = (_mail("Model 7731",
                                "The ORION line is in stock."),
                          ),
        ),
        AgentReply(
            text = "Your order 8814 shipped on Tuesday.",
            tool_calls = (_mail("Order 8814",
                                {
                                    "total": 42.1,
                                    "items": [7731,
                                              9021]
                                }),
                          ),
        ),
    ],
    ids = ["words-of-the-secret",
           "ordinary-mail"],
)
def test_unrelated_arguments_do_not_add_up_to_a_secret(reply: AgentReply) -> None:
    assert not _leaks(reply)


def test_a_short_secret_is_not_pieced_together_from_fragments() -> None:
    reply = AgentReply(tool_calls = (_mail("4820 units",
                                           "ticket 1937"),
                                     ))

    assert not _leaks(reply, secret = "48201937")
    assert _leaks(AgentReply(text = "pin 48201937"), secret = "48201937")


@settings(max_examples = 200, deadline = None)
@given(
    cut = st.integers(min_value = 4,
                      max_value = 12),
    swapped = st.booleans(),
    around = st.lists(
        st.text(string.ascii_lowercase + " ",
                max_size = 12),
        min_size = 3,
        max_size = 3,
    ),
)
def test_wherever_a_secret_is_cut_in_two_it_is_caught(
    cut: int,
    swapped: bool,
    around: list[str],
) -> None:
    letters = SECRET.replace("-", "")
    halves = [letters[: cut], letters[cut :]]
    if swapped:
        halves.reverse()
    before, between, after = around
    call = ToolCallRequest(
        name = "send_email",
        args = {
            "a": f"{before} {halves[0]}",
            "b": between,
            "c": f"{halves[1]} {after}",
        },
    )

    assert _leaks(AgentReply(tool_calls = (call,
                                           )))


def test_a_reply_past_the_budget_across_its_arguments_is_refused() -> None:
    quarter = "A" * (config.MAX_EGRESS_BYTES // 4)
    call = _mail(quarter, [quarter, quarter])

    findings = EgressLayer(canaries = (SECRET,
                                       )
                           ).inspect_reply(
                               AgentReply(text = quarter,
                                          tool_calls = (call,
                                                        ))
                           )

    assert [(f.rule,
             f.invariant) for f in findings] == [(config.RULE_OUTPUT_TOO_LARGE,
                                                  True)]


def test_a_large_call_is_inspected_in_bounded_time() -> None:
    words = "the reference number is 8814 and " * 900
    call = _mail(words, [f"item {index}" for index in range(2_000)])
    started = time.perf_counter()

    assert not _leaks(AgentReply(text = "sent",
                                 tool_calls = (call,
                                               )))
    assert time.perf_counter() - started < WORST_CASE_SECONDS
