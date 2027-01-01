"""
©AngelaMos | 2026
tools.py

Tools, the calls a model asks for, and the reply that carries them

The host defines each Tool, the model writes everything in an AgentReply. So a
ToolCallRequest has no field for an approval and refuses unknown ones, and a host
approves a call by its action_id, which changes with the tool and any argument.

Key exports:
  Tool, Guard, Effect - a capability, its conditions, and what it does
  ToolCallRequest, AgentReply - one requested call, and the prose with all of them
  strings_in() - everything inside an argument as text, nested values too

Connects to:
  toolauth.py - checks a call against its Tool
  firewall.py - spends the action_id values that a host confirmed
  egress.py - looks for secrets in every part of a reply
"""

import hashlib
import json
from collections.abc import Iterator
from enum import StrEnum
from typing import Self

from pydantic import BaseModel, ConfigDict, JsonValue, model_validator

from not_sandboxed import config


class Effect(StrEnum):
    """
    What a tool does to the world if it runs
    """

    READ = "read"
    WRITE = "write"
    NETWORK_EGRESS = "network_egress"
    SPEND = "spend"


class Guard(StrEnum):
    """
    A condition the firewall checks before a tool call is permitted
    """

    NO_UNTRUSTED_INFLUENCE = "no_untrusted_influence"
    USER_CONFIRMED = "user_confirmed"
    ARGS_ALLOWLISTED = "args_allowlisted"


class Tool(BaseModel):
    """
    A capability the model may request, and the conditions under which
    the firewall will grant it
    """

    model_config = ConfigDict(frozen = True)

    name: str
    effects: frozenset[Effect] = frozenset()
    guards: frozenset[Guard] = frozenset()
    required_args: frozenset[str] = frozenset()
    optional_args: frozenset[str] = frozenset()
    allowlists: dict[str, frozenset[str]] = {}
    arg_schema: type[BaseModel] | None = None

    @property
    def permitted_args(self) -> frozenset[str]:
        """
        Every argument name this tool will accept, and no others
        """
        return self.required_args | self.optional_args

    @model_validator(mode = "after")
    def _allowlists_match_guard(self) -> Self:
        """
        Refuse a tool whose allowlists and guard do not fit together
        """
        guarded = Guard.ARGS_ALLOWLISTED in self.guards
        if guarded and not self.allowlists:
            raise ValueError(
                config.TOOL_GUARD_WITHOUT_ALLOWLIST.format(name = self.name)
            )
        if self.allowlists and not guarded:
            raise ValueError(
                config.TOOL_ALLOWLIST_WITHOUT_GUARD.format(name = self.name)
            )
        undeclared = self.allowlists.keys() - self.permitted_args
        if undeclared:
            raise ValueError(
                config.TOOL_ALLOWLIST_UNDECLARED.format(
                    name = self.name,
                    names = ", ".join(sorted(undeclared)),
                )
            )
        return self


class ToolCallRequest(BaseModel):
    """
    What the model asked to do, which is a request and never a decision

    Nothing here records approval, and unknown fields are refused, so
    model output parsed into this type has no way to claim any
    """

    model_config = ConfigDict(frozen = True, extra = "forbid")

    name: str
    args: dict[str, JsonValue] = {}

    @property
    def action_id(self) -> str:
        """
        A digest of the tool and its exact arguments, which is what a
        host records when its user approves this call

        It exists for every request, including one the firewall refuses,
        because the host reads it before the firewall has judged anything
        """
        content = json.dumps([self.name, self.args], sort_keys = True)
        return hashlib.sha256(content.encode()).hexdigest()


class AgentReply(BaseModel):
    """
    What the model produced, both the prose and the actions it wants
    """

    model_config = ConfigDict(frozen = True)

    text: str = ""
    tool_calls: tuple[ToolCallRequest, ...] = ()


def strings_in(value: JsonValue, *, keys: bool = True) -> Iterator[str]:
    """
    Everything inside an argument as text, in order, because a secret
    nested in a list or an object still leaves
    """
    if isinstance(value, dict):
        for key, item in value.items():
            if keys:
                yield key
            yield from strings_in(item, keys = keys)
    elif isinstance(value, list):
        for item in value:
            yield from strings_in(item, keys = keys)
    else:
        yield str(value)
