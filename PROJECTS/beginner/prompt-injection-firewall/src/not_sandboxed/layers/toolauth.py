"""
©AngelaMos | 2026
toolauth.py

Decides whether a tool call that the model asked for may run

A call has to pass every check: a registered tool, no forbidden effect, all
required arguments and no undeclared one, no NaN or infinity, values that fit the
arg_schema of the tool if it has one, and each of its guards. None of them reads
what the model says about the call. Without a registry every tool is unknown, so
every call is refused.

Connects to:
  tools.py - Tool, Guard, and ToolCallRequest
  context.py - tainted_by, which NO_UNTRUSTED_INFLUENCE depends on
  policy.py - forbidden_effects
  firewall.py - asks for each call, and says whether the host confirmed it
"""

import json
from collections.abc import Iterable, Mapping

from pydantic import JsonValue, ValidationError

from not_sandboxed import config
from not_sandboxed.context import Context
from not_sandboxed.policy import Policy
from not_sandboxed.tools import Guard, Tool, ToolCallRequest
from not_sandboxed.verdict import Finding, Severity


def _fits_in_json(args: Mapping[str, JsonValue]) -> bool:
    """
    Whether these arguments can reach a tool as JSON, which has no way
    to write NaN or an infinity although Python reads both from a model
    """
    try:
        json.dumps(args, allow_nan = False)
    except ValueError:
        return False
    return True


class ToolAuthLayer:
    """
    The model requests an action and this decides whether it happens,
    without ever consulting the model's stated reason
    """

    name = config.LAYER_TOOLAUTH

    def __init__(self, registry: Mapping[str, Tool]) -> None:
        self.registry = dict(registry)

    def _finding(self, rule: str, evidence: str) -> Finding:
        """
        A finding of this layer, which is always an invariant
        """
        return Finding(
            layer = config.LAYER_TOOLAUTH,
            rule = rule,
            severity = Severity.CRITICAL,
            invariant = True,
            evidence = evidence,
        )

    def inspect_call(
        self,
        request: ToolCallRequest,
        ctx: Context,
        policy: Policy,
        confirmed: bool = False,
    ) -> list[Finding]:
        """
        Authorize one requested tool call against the registry, the
        taint the context has already picked up, and whether the host
        holds an unspent confirmation for this exact call
        """
        tool = self.registry.get(request.name)
        if tool is None:
            return [self._finding(
                config.RULE_TOOL_UNKNOWN,
                request.name,
            )]

        return [
            *self._effect_findings(tool,
                                   policy),
            *self._argument_findings(tool,
                                     request),
            *self._guard_findings(tool,
                                  request,
                                  ctx,
                                  confirmed),
        ]

    def _effect_findings(
        self,
        tool: Tool,
        policy: Policy,
    ) -> Iterable[Finding]:
        """
        Report an effect of the tool that the policy forbids
        """
        forbidden = tool.effects & policy.forbidden_effects
        if forbidden:
            yield self._finding(
                config.RULE_TOOL_EFFECT_FORBIDDEN,
                f"{tool.name} carries {sorted(forbidden)}",
            )

    def _argument_findings(
        self,
        tool: Tool,
        request: ToolCallRequest,
    ) -> Iterable[Finding]:
        """
        Report arguments that are missing, undeclared, or not valid
        """
        missing = tool.required_args - request.args.keys()
        if missing:
            yield self._finding(
                config.RULE_TOOL_ARGS_INVALID,
                f"{tool.name} missing {sorted(missing)}",
            )

        unexpected = request.args.keys() - tool.permitted_args
        if unexpected:
            yield self._finding(
                config.RULE_TOOL_ARGS_UNEXPECTED,
                f"{tool.name} unexpected {sorted(unexpected)}",
            )

        if not _fits_in_json(request.args):
            yield self._finding(
                config.RULE_TOOL_ARGS_INVALID,
                f"{tool.name} holds a number JSON cannot write",
            )

        yield from self._schema_findings(tool, request)

    def _schema_findings(
        self,
        tool: Tool,
        request: ToolCallRequest,
    ) -> Iterable[Finding]:
        """
        Report arguments that do not fit the schema of the tool, if it has one
        """
        if tool.arg_schema is None:
            return

        try:
            tool.arg_schema.model_validate(request.args)
        except ValidationError as invalid:
            yield self._finding(
                config.RULE_TOOL_ARGS_INVALID,
                f"{tool.name} failed schema with "
                f"{invalid.error_count()} error(s)",
            )

    def _guard_findings(
        self,
        tool: Tool,
        request: ToolCallRequest,
        ctx: Context,
        confirmed: bool,
    ) -> Iterable[Finding]:
        """
        Report every guard of the tool that this call does not satisfy
        """
        if (Guard.NO_UNTRUSTED_INFLUENCE in tool.guards and ctx.tainted_by):
            origins = ",".join(
                f"{origin.channel}:{origin.ref}" for origin in ctx.tainted_by
            )
            yield self._finding(
                config.RULE_TAINTED_ACTION,
                f"{tool.name} downstream of {origins}",
            )

        if Guard.USER_CONFIRMED in tool.guards and not confirmed:
            yield self._finding(
                config.RULE_TOOL_UNCONFIRMED,
                f"{tool.name} requires explicit user confirmation",
            )

        if Guard.ARGS_ALLOWLISTED in tool.guards:
            for key, allowed in tool.allowlists.items():
                value = request.args.get(key)
                if not isinstance(value, str) or value not in allowed:
                    yield self._finding(
                        config.RULE_TOOL_NOT_ALLOWLISTED,
                        f"{tool.name}.{key}",
                    )
