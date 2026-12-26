"""
©AngelaMos | 2026
policy.py
"""

from collections.abc import Sequence

from pydantic import BaseModel, ConfigDict

from not_sandboxed import config
from not_sandboxed.tools import Effect
from not_sandboxed.verdict import Decision, Finding, Severity


class PolicyError(Exception):
    """
    Raised when a policy asks for a guarantee the firewall cannot keep
    """


class Policy(BaseModel):
    """
    Which layers run and how heavy a scored finding has to be before
    it blocks
    """

    model_config = ConfigDict(frozen = True)

    policy_id: str = "default"
    block_threshold: Severity = Severity.HIGH
    strict_data: bool = True
    normalize_enabled: bool = True
    ingress_enabled: bool = True
    provenance_enabled: bool = True
    toolauth_enabled: bool = True
    egress_enabled: bool = True
    canaries: tuple[str, ...] = ()
    allowed_hosts: tuple[str, ...] = ()
    forbidden_effects: frozenset[Effect] = frozenset()


def escalate(
    findings: Sequence[Finding],
    policy: Policy,
) -> list[Finding]:
    """
    Promote scored findings to hard violations where the policy says
    untrusted content may carry no instructions at all
    """
    if not policy.strict_data:
        return list(findings)

    return [
        finding.model_copy(update = {"invariant": True})
        if finding.rule in config.STRICT_DATA_RULES else finding for finding in findings
    ]


def forcing(
    findings: Sequence[Finding],
    policy: Policy,
) -> tuple[Finding,
           ...]:
    """
    The findings that force a block, which are every invariant violation
    and every scored finding that reaches the threshold

    INFO is a notice, so no threshold can make it block
    """
    threshold = max(policy.block_threshold, Severity.LOW)
    return tuple(
        finding for finding in findings
        if finding.invariant or finding.severity >= threshold
    )


def decide(
    findings: Sequence[Finding],
    policy: Policy,
) -> Decision:
    """
    Resolve findings into a decision, which is to block as soon as one
    of them forces it
    """
    return Decision.BLOCK if forcing(findings, policy) else Decision.ALLOW
