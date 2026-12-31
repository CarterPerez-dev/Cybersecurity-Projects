"""
©AngelaMos | 2026
verdict.py

Findings and verdicts, the types that every layer and every caller share

An invariant finding blocks whatever the policy says, any other has to reach its
threshold. Evidence can quote the inspected text, so it is as hostile as that
text, and the answers of the proxy and the arena leave it out.

Key exports:
  Finding, Verdict - one rule that fired, and the decision with all of them
  Severity, Decision - the weight of a finding, and allow or block
  encodable() - spells out half a surrogate pair, which UTF-8 cannot carry

Connects to:
  policy.py - decides by severity and invariant
  audit.py - logs a digest of the evidence
"""

from enum import IntEnum, StrEnum

from pydantic import BaseModel, ConfigDict, field_validator


def encodable(text: str) -> str:
    """
    Text with half a surrogate pair spelled out, which hostile input can
    contain and no JSON or UTF-8 sink accepts
    """
    return text.encode("utf-8", "backslashreplace").decode()


class Severity(IntEnum):
    """
    How much a scored finding weighs, ordered so a policy can set a
    threshold against it
    """

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class Decision(StrEnum):
    """
    What the firewall concluded about one inspection
    """

    ALLOW = "allow"
    BLOCK = "block"


class Finding(BaseModel):
    """
    One rule firing, naming itself so a consumer can say which layer
    and which rule decided
    """

    model_config = ConfigDict(frozen = True)

    layer: str
    rule: str
    severity: Severity
    invariant: bool
    span_index: int | None = None
    evidence: str = ""

    @field_validator("evidence")
    @classmethod
    def _can_be_encoded(cls, evidence: str) -> str:
        """
        Keep the evidence in a form that can be written anywhere
        """
        return encodable(evidence)


class Verdict(BaseModel):
    """
    The result of one inspection, carrying every finding that fired and,
    in blocked_by, the ones that forced a block
    """

    model_config = ConfigDict(frozen = True)

    decision: Decision
    findings: tuple[Finding, ...] = ()
    blocked_by: tuple[Finding, ...] = ()
    policy_id: str = ""
    elapsed_ms: float = 0.0
