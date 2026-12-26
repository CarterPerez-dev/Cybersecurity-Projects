"""
©AngelaMos | 2026
verdict.py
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
