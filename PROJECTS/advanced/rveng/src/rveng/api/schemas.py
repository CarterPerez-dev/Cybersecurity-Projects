"""
©AngelaMos | 2026
schemas.py

Pydantic models for challenge.json and for what the API takes and returns

The models of challenge.json are strict. An offset written as "0x1154" or as
4436.0 is an error, and the challenge is then not loaded. All other models are
written out a second time in api/types/index.ts of the frontend, and no test
compares the two, so a field that is renamed here has to be renamed there too.

Key exports:
  ChallengeManifest - a whole challenge.json, with one of three kinds of answer
  ChallengeSummary, ChallengeDetail - a challenge in the list and on its own
  HexView, ElfView, DisasmView, CfgView, XrefsView, StringsView - the analyses
  SubmitRequest, SubmitResult, ProgressView - answers and what came of them

Connects to:
  store.py, routes.py - read challenge.json, and answer requests
  limits.py - the longest answer and session name
  index.ts (types) - the same models in TypeScript
"""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from rveng.api.limits import DEFAULT_SESSION, MAX_ANSWER_LEN, MAX_SESSION_LEN


class ManifestModel(BaseModel):
    """
    A part of challenge.json, where a value of the wrong type is an error
    """

    model_config = ConfigDict(strict = True)


class FoundValueAnswer(ManifestModel):
    """
    An answer that is a number or a text
    """

    category: Literal["found_value"]
    expected: int | str


class IdentifiedSymbolAnswer(ManifestModel):
    """
    An answer that is the name of a symbol
    """

    category: Literal["identified_symbol"]
    name: str


class PatchedBytesAnswer(ManifestModel):
    """
    An answer that is bytes, written in hex, for one offset in the target
    """

    category: Literal["patched_bytes"]
    offset: int
    patch: str


ManifestAnswer = FoundValueAnswer | IdentifiedSymbolAnswer | PatchedBytesAnswer


class ChallengeManifest(ManifestModel):
    """
    Everything that challenge.json says about a challenge
    """

    id: str
    module: str
    title: str
    mission: str
    answer: Annotated[ManifestAnswer, Field(discriminator = "category")]
    gate: int | None = None


class ChallengeSummary(BaseModel):
    id: str
    module: str
    title: str


class ChallengeDetail(BaseModel):
    id: str
    module: str
    title: str
    mission: str
    category: str
    size: int


class HexView(BaseModel):
    base: int
    length: int
    lines: list[str]


class FunctionView(BaseModel):
    name: str
    value: int
    size: int


class DiscoveredFunctionView(BaseModel):
    address: int
    label: str


class SectionView(BaseModel):
    index: int
    name: str
    type: str
    addr: int
    offset: int
    size: int
    flags: str


class ElfView(BaseModel):
    type: int
    machine: int
    entry: int
    sections: list[SectionView]
    functions: list[FunctionView]
    discovered: list[DiscoveredFunctionView]


class InstructionView(BaseModel):
    address: int
    mnemonic: str
    op_str: str
    bytes: str
    immediate: int | None
    branch_target: int | None
    rip_target: int | None
    call_name: str | None
    is_gate: bool


class DisasmView(BaseModel):
    symbol: str
    instructions: list[InstructionView]
    gate_address: int | None


class CfgBlockView(BaseModel):
    start: int
    end: int
    instructions: list[int]


class CfgEdgeView(BaseModel):
    src: int
    dst: int
    kind: str


class CfgView(BaseModel):
    symbol: str
    blocks: list[CfgBlockView]
    edges: list[CfgEdgeView]


class XrefView(BaseModel):
    from_addr: int
    to_addr: int
    kind: str


class XrefsView(BaseModel):
    target: int
    references: list[XrefView]


class StringView(BaseModel):
    offset: int
    text: str


class StringsView(BaseModel):
    strings: list[StringView]


class SubmitRequest(BaseModel):
    answer: str
    session: str = Field(DEFAULT_SESSION, max_length = MAX_SESSION_LEN)

    def within_limits(self) -> bool:
        """
        Whether the answer is short enough to be graded
        """
        return len(self.answer) <= MAX_ANSWER_LEN


class SubmitResult(BaseModel):
    correct: bool
    message: str
    revealed_source: str | None


class ProgressView(BaseModel):
    session: str
    solved: list[str]
    total: int
