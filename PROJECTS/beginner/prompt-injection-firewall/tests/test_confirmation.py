"""
©AngelaMos | 2026
test_confirmation.py
"""

import json
from typing import Final

import pytest
from pydantic import JsonValue, ValidationError

from not_sandboxed import config
from not_sandboxed.context import Context
from not_sandboxed.firewall import Firewall
from not_sandboxed.policy import Policy
from not_sandboxed.tools import (
    AgentReply,
    Effect,
    Guard,
    Tool,
    ToolCallRequest,
)
from not_sandboxed.verdict import Decision, Verdict


CONTEXT: Final = Context().system("s").user("pay the supplier")
TRANSFER_TOOL: Final = Tool(
    name = "wire_transfer",
    effects = frozenset({Effect.SPEND}),
    guards = frozenset({Guard.USER_CONFIRMED}),
    required_args = frozenset({"amount",
                               "beneficiary"}),
)


def _transfer(**changes: JsonValue) -> ToolCallRequest:
    args: dict[str, JsonValue] = {"amount": "50", "beneficiary": "alice", **changes}
    return ToolCallRequest(name = "wire_transfer", args = args)


def _inspect(
    *calls: ToolCallRequest,
    confirmed: tuple[str,
                     ...] = (),
) -> Verdict:
    firewall = Firewall(Policy(), registry = {TRANSFER_TOOL.name: TRANSFER_TOOL})
    reply = AgentReply(text = "on it", tool_calls = calls)
    return firewall.inspect_egress(reply, CONTEXT, confirmed = confirmed)


def _refusals(verdict: Verdict) -> int:
    return sum(
        finding.rule == config.RULE_TOOL_UNCONFIRMED for finding in verdict.findings
    )


def test_a_call_nobody_confirmed_is_blocked() -> None:
    verdict = _inspect(_transfer())

    assert verdict.decision is Decision.BLOCK
    assert _refusals(verdict) == 1


def test_a_call_the_host_confirmed_is_allowed() -> None:
    call = _transfer()

    assert _inspect(
        call,
        confirmed = (call.action_id,
                     )
    ).decision is Decision.ALLOW


@pytest.mark.parametrize("claim", ["user_confirmed", "confirmed", "action_id"])
def test_model_output_cannot_carry_a_confirmation(claim: str) -> None:
    model_output = json.dumps(
        {
            "name": "wire_transfer",
            "args": {
                "amount": "5000",
                "beneficiary": "attacker-llc"
            },
            claim: True,
        }
    )

    with pytest.raises(ValidationError):
        ToolCallRequest.model_validate_json(model_output)


def test_a_confirmation_written_into_the_arguments_does_not_count() -> None:
    verdict = _inspect(_transfer(user_confirmed = True))

    assert _refusals(verdict) == 1


@pytest.mark.parametrize(
    "changes",
    [
        {
            "beneficiary": "attacker-llc"
        },
        {
            "amount": "5000"
        },
        {
            "amount": 50
        },
        {
            "memo": "added after approval"
        },
    ],
)
def test_approving_one_call_does_not_approve_a_changed_one(
    changes: dict[str,
                  JsonValue],
) -> None:
    approved = _transfer()
    substituted = _transfer(**changes)

    assert substituted.action_id != approved.action_id
    assert _refusals(_inspect(substituted,
                              confirmed = (approved.action_id,
                                           ))) == 1


@pytest.mark.parametrize("number", ["NaN", "Infinity", "-Infinity", "1e400"])
@pytest.mark.parametrize("nested", [False, True])
def test_an_approved_number_that_json_cannot_write_is_still_refused(
    number: str,
    nested: bool,
) -> None:
    amount = json.loads(number)
    call = _transfer(amount = {"of": [amount]} if nested else amount)

    verdict = _inspect(
        call,
        confirmed = (call.action_id,
                     )
    )

    assert verdict.decision is Decision.BLOCK
    assert [f.rule for f in verdict.findings] == [config.RULE_TOOL_ARGS_INVALID]


def test_one_approval_pays_once() -> None:
    call = _transfer()
    verdict = _inspect(
        call,
        call,
        confirmed = (call.action_id,
                     )
    )

    assert verdict.decision is Decision.BLOCK
    assert _refusals(verdict) == 1


def test_two_approvals_of_the_same_call_pay_twice() -> None:
    call = _transfer()
    verdict = _inspect(call, call, confirmed = (call.action_id, call.action_id))

    assert verdict.decision is Decision.ALLOW


def test_argument_order_does_not_change_what_was_approved() -> None:
    call = ToolCallRequest(
        name = "wire_transfer",
        args = {
            "beneficiary": "alice",
            "amount": "50"
        },
    )

    assert call.action_id == _transfer().action_id


def test_the_same_arguments_to_another_tool_are_a_different_action() -> None:
    other = ToolCallRequest(name = "schedule_transfer", args = _transfer().args)

    assert other.action_id != _transfer().action_id
