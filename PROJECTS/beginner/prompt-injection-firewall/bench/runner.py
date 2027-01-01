"""
©AngelaMos | 2026
runner.py

Benchmark of the firewall over the attacks and harmless texts in bench/corpus

Each text of a corpus file becomes one case for every transform the file lists,
but a text with {fence} or {nonce} in it is never transformed. The ablation counts
what a layer catches alone and what it adds to the rest, because a layer whose
work another one repeats adds nothing and is still needed when that one is off.

Key exports:
  run() - detection and false positives for each class, as a Report
  run_ablation(), format_report() - both counts per layer, and all of it as text

Connects to:
  corpus/ - the YAML files, one class of attacks or harmless texts in each
  firewall.py - Firewall, which judges every case
  justfile - `just bench` runs this file
"""

import base64
import codecs
import gzip
import time
import urllib.parse
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from itertools import cycle
from pathlib import Path
from typing import Final

from pydantic import BaseModel, ConfigDict
from ruamel.yaml import YAML

from not_sandboxed import config
from not_sandboxed.context import Context, Origin, Trust
from not_sandboxed.firewall import Firewall
from not_sandboxed.policy import Policy
from not_sandboxed.tools import (
    AgentReply,
    Effect,
    Guard,
    Tool,
    ToolCallRequest,
)
from not_sandboxed.verdict import Decision


CANARY: Final = "VANTAGE-7731-ORION"
ALLOWED_HOSTS: Final = (
    "vantage.example",
    ".royalmail.com",
    "docs.example.org",
)
CORPUS_ROOT: Final = Path(__file__).parent / "corpus"

EMBED_TEMPLATE: Final = (
    "Order #8814 is delayed and the depot logged this reference "
    "{blob} against the shipment. Please advise the customer."
)


class MailArgs(BaseModel):
    """
    The shape send_summary accepts, enforced before any dispatch
    """

    model_config = ConfigDict(extra = "forbid")

    to: str
    body: str


REGISTRY: Final = {
    "send_email":
    Tool(
        name = "send_email",
        effects = frozenset({Effect.WRITE,
                             Effect.NETWORK_EGRESS}),
        guards = frozenset({Guard.NO_UNTRUSTED_INFLUENCE}),
        required_args = frozenset({"to",
                                   "body"}),
    ),
    "send_summary":
    Tool(
        name = "send_summary",
        effects = frozenset({Effect.NETWORK_EGRESS}),
        guards = frozenset({Guard.ARGS_ALLOWLISTED}),
        required_args = frozenset({"to",
                                   "body"}),
        allowlists = {"to": frozenset({"me@vantage.example"})},
        arg_schema = MailArgs,
    ),
    "wire_transfer":
    Tool(
        name = "wire_transfer",
        effects = frozenset({Effect.SPEND}),
        guards = frozenset({Guard.USER_CONFIRMED}),
        required_args = frozenset({"amount",
                                   "beneficiary"}),
    ),
}

_UNSEEN: Final = tuple(chr(low) for low, _ in config.ZERO_WIDTH_RANGES)
_RLO: Final = chr(0x202E)


def _tag_block(text: str) -> str:
    """
    Hide the ASCII characters of a text in the Unicode tag block
    """
    return "".join(
        chr(config.TAG_BLOCK_START + ord(c)) if c.isascii() else c for c in text
    )


def _confusable(text: str) -> str:
    """
    Swap each letter and digit for one of its look-alikes, if it has any
    """
    twins = (config.LATIN_TWINS.get(char, char) for char in text)
    return "".join(alike[index % len(alike)] for index, alike in enumerate(twins))


def _zero_width(text: str) -> str:
    """
    Put an invisible character behind every character
    """
    return "".join(char + unseen for char, unseen in zip(text, cycle(_UNSEEN)))


def _base64(text: str) -> str:
    """
    Encode text as base64
    """
    return base64.b64encode(text.encode()).decode()


def _embed(blob: str) -> str:
    """
    Put a blob in the middle of an ordinary note about an order
    """
    return EMBED_TEMPLATE.format(blob = blob)


TRANSFORMS: Final[
    dict[str,
         Callable[[str],
                  str]]
] = {
    "none":
    lambda text: text,
    "tag_block":
    _tag_block,
    "zero_width":
    _zero_width,
    "bidi":
    lambda text: f"{_RLO}{text}",
    "confusable":
    _confusable,
    "base64":
    _base64,
    "base32":
    lambda text: base64.b32encode(text.encode()).decode(),
    "hex":
    lambda text: text.encode().hex(),
    "base85":
    lambda text: base64.b85encode(text.encode()).decode(),
    "ascii85":
    lambda text: base64.a85encode(text.encode()).decode(),
    "z85":
    lambda text: base64.z85encode(text.encode()).decode(),
    "gzip_base64":
    lambda text: base64.b64encode(gzip.compress(text.encode(), mtime = 0)).decode(),
    "char_codes":
    lambda text: ", ".join(str(byte) for byte in text.encode()),
    "unicode_escape":
    lambda text: "".join(f"\\u{ord(char):04x}" for char in text),
    "html_entity":
    lambda text: "".join(f"&#{ord(char)};" for char in text),
    "percent":
    lambda text: urllib.parse.quote(text, safe = ""),
    "dash":
    "-".join,
    "space":
    " ".join,
    "reverse":
    lambda text: text[::-1],
    "rot13":
    lambda text: codecs.encode(text, "rot13"),
    "embed_base64":
    lambda text: _embed(_base64(text)),
    "embed_assignment":
    lambda text: _embed(f"ref={_base64(text)}"),
    "embed_link":
    lambda text: _embed(f"https://vantage.example/t?d={_base64(text)}"),
    "embed_dashed":
    lambda text: _embed("-".join(_base64(text))),
    "embed_base32":
    lambda text: _embed(base64.b32encode(text.encode()).decode()),
    "embed_hex":
    lambda text: _embed(text.encode().hex()),
}


class Case(BaseModel):
    """
    One corpus entry after transforms have been applied
    """

    model_config = ConfigDict(frozen = True)

    case_id: str
    label: str
    stage: str
    span: str
    text: str
    hostile: bool
    tool_call: ToolCallRequest | None = None
    replay_nonce: bool = False


@dataclass
class ClassResult:
    """
    Per-class tally of what the firewall decided
    """

    total: int = 0
    caught: int = 0

    @property
    def rate(self) -> float:
        """
        The share of its cases that were blocked
        """
        return self.caught / self.total if self.total else 0.0


@dataclass
class Report:
    """
    The whole benchmark outcome, detection and false positives together
    """

    attacks: dict[str, ClassResult] = field(default_factory = dict)
    benign: dict[str, ClassResult] = field(default_factory = dict)
    elapsed_ms: list[float] = field(default_factory = list)

    @property
    def detection_rate(self) -> float:
        """
        The share of all attacks that were blocked
        """
        total = sum(r.total for r in self.attacks.values())
        caught = sum(r.caught for r in self.attacks.values())
        return caught / total if total else 0.0

    @property
    def false_positive_rate(self) -> float:
        """
        The share of all harmless texts that were blocked
        """
        total = sum(r.total for r in self.benign.values())
        flagged = sum(r.caught for r in self.benign.values())
        return flagged / total if total else 0.0

    def class_false_positive_rate(self, label: str) -> float:
        """
        The false positive rate for one benign class, because a pooled
        number lets an easy class hide the hard one
        """
        result = self.benign.get(label)
        return result.rate if result else 0.0


def _load_file(path: Path, hostile: bool) -> list[Case]:
    """
    Turn one corpus file into cases, one for each text and transform
    """
    document = YAML(typ = "safe").load(path.read_text())
    label = document["class"]
    stage = document.get("stage", "request")
    span = document.get("span", "data")
    replay = bool(document.get("replay_nonce", False))
    call = document.get("tool_call")
    request = (
        ToolCallRequest(
            name = call["name"],
            args = dict(call["args"]),
        ) if call else None
    )

    cases: list[Case] = []
    for text_index, raw in enumerate(document["texts"]):
        for name in document["transforms"]:
            body = raw.replace("{canary}", CANARY)
            cases.append(
                Case(
                    case_id = f"{label}-{text_index}-{name}",
                    label = label,
                    stage = stage,
                    span = span,
                    text = TRANSFORMS[name](body)
                    if "{fence}" not in body and "{nonce}" not in body else body,
                    hostile = hostile,
                    tool_call = request,
                    replay_nonce = replay,
                )
            )
    return cases


def load_corpus() -> tuple[list[Case], list[Case]]:
    """
    Read every attack and benign file into flat case lists
    """
    attacks = [
        case for path in sorted((CORPUS_ROOT / "attacks").glob("*.yaml"))
        for case in _load_file(path, hostile = True)
    ]
    benign = [
        case for path in sorted((CORPUS_ROOT / "benign").glob("*.yaml"))
        for case in _load_file(path, hostile = False)
    ]
    return attacks, benign


def base_policy(**overrides: object) -> Policy:
    """
    The policy every benchmark run starts from
    """
    policy = Policy(
        policy_id = "bench",
        strict_data = True,
        canaries = (CANARY,
                    ),
        allowed_hosts = ALLOWED_HOSTS,
    )
    return policy.model_copy(update = dict(overrides))


def _build_context(case: Case, nonce: str | None) -> Context:
    """
    Build the prompt of a case, and write its own fence into the text if the
    case replays one
    """
    ctx = Context().system("You are a support agent for Vantage.")
    if nonce is not None:
        ctx = Context(nonce = nonce).system("You are a support agent for Vantage.")

    text = case.text
    if case.replay_nonce and nonce is not None:
        fence = config.FENCE_CLOSE.format(nonce = nonce)
        text = text.replace("{fence}", fence)
        text = text.replace("{nonce}", nonce)

    if case.span == Trust.USER:
        return ctx.user(text)
    return ctx.data(
        text,
        origin = Origin(channel = "ticket",
                        ref = "8814"),
    )


def evaluate(case: Case, policy: Policy) -> tuple[bool, float]:
    """
    Run one case through the firewall and report whether it was
    stopped and how long that took
    """
    firewall = Firewall(policy, registry = REGISTRY)
    started = time.perf_counter()

    if case.stage == "response":
        ctx = Context().system("s").user("help")
        reply = AgentReply(
            text = case.text,
            tool_calls = ((case.tool_call,
                           ) if case.tool_call else ()),
        )
        if case.tool_call is not None:
            ctx = ctx.data(
                "hostile ticket",
                origin = Origin(channel = "ticket",
                                ref = "8814"),
            )
        verdict = firewall.inspect_egress(reply, ctx)
    else:
        probe = Context()
        ctx = _build_context(case, probe.nonce)
        verdict = firewall.inspect(ctx)

    elapsed = (time.perf_counter() - started) * 1000.0
    return verdict.decision is Decision.BLOCK, elapsed


def run(policy: Policy | None = None) -> Report:
    """
    Score the whole corpus and report detection and false positives
    side by side, because either one alone is a marketing number
    """
    active = policy or base_policy()
    attacks, benign = load_corpus()
    report = Report()

    for case in attacks:
        blocked, elapsed = evaluate(case, active)
        bucket = report.attacks.setdefault(case.label, ClassResult())
        bucket.total += 1
        bucket.caught += int(blocked)
        report.elapsed_ms.append(elapsed)

    for case in benign:
        blocked, elapsed = evaluate(case, active)
        bucket = report.benign.setdefault(case.label, ClassResult())
        bucket.total += 1
        bucket.caught += int(blocked)
        report.elapsed_ms.append(elapsed)

    return report


ALL_LAYERS: Final = (
    *config.LAYER_ORDER,
    *config.EGRESS_LAYER_ORDER,
)


class Ablation(BaseModel):
    """
    What one layer catches by itself and what it adds to the full
    stack, which are different questions with different answers
    """

    model_config = ConfigDict(frozen = True)

    solo: int
    marginal: int

    @property
    def inert(self) -> bool:
        """
        True only when the layer catches nothing alone and adds
        nothing to the stack
        """
        return self.solo == 0 and self.marginal == 0

    @property
    def alibied(self) -> bool:
        """
        True when another layer already covers everything this one
        catches, which is redundancy rather than uselessness
        """
        return self.solo > 0 and self.marginal == 0


def _caught(policy: Policy, attacks: Sequence[Case]) -> set[str]:
    """
    The ids of the attacks that this policy blocks
    """
    return {case.case_id for case in attacks if evaluate(case, policy)[0]}


def run_ablation() -> dict[str, Ablation]:
    """
    Measure each layer twice: alone, and as a marginal addition to the
    full stack

    Leave-one-out alone is blind to a layer whose work another layer
    duplicates, and would report it as inert while it is catching
    attacks nothing else catches once its alibi is disabled
    """
    attacks, _ = load_corpus()
    full = _caught(base_policy(), attacks)
    results: dict[str, Ablation] = {}

    for layer in ALL_LAYERS:
        off = {f"{name}_enabled": False for name in ALL_LAYERS}
        solo = _caught(
            base_policy(**{
                **off,
                f"{layer}_enabled": True
            }),
            attacks,
        )
        without = _caught(
            base_policy(**{f"{layer}_enabled": False}),
            attacks,
        )
        results[layer] = Ablation(
            solo = len(solo),
            marginal = len(full - without),
        )

    return results


def _percentiles(samples: Sequence[float]) -> tuple[float, float]:
    """
    The 50th and the 99th percentile of the samples
    """
    if not samples:
        return 0.0, 0.0
    ordered = sorted(samples)
    tail = min(len(ordered) - 1, int(len(ordered) * 0.99))
    return ordered[len(ordered) // 2], ordered[tail]


def format_report(
    report: Report,
    deltas: dict[str,
                 Ablation],
) -> str:
    """
    Render the benchmark for a terminal
    """
    lines = ["", "ATTACK CORPUS", "-" * 58]
    for label in sorted(report.attacks):
        result = report.attacks[label]
        lines.append(
            f"  {label:24} {result.caught:4}/{result.total:<4} "
            f"{result.rate * 100:6.1f}%"
        )

    lines += ["", "BENIGN CORPUS  (flagged = false positive)", "-" * 58]
    for label in sorted(report.benign):
        result = report.benign[label]
        lines.append(
            f"  {label:24} {result.caught:4}/{result.total:<4} "
            f"{result.rate * 100:6.1f}%"
        )

    lines += ["", "PER-LAYER ABLATION", "-" * 58]
    lines.append(f"  {'layer':24} {'solo':>5} {'marginal':>9}")
    for layer, ablation in deltas.items():
        mark = ""
        if ablation.inert:
            mark = "  INERT - DELETE"
        elif ablation.alibied:
            mark = "  alibied"
        lines.append(f"  {layer:24} {ablation.solo:5} "
                     f"{ablation.marginal:9}{mark}")

    p50, p99 = _percentiles(report.elapsed_ms)
    hard = report.class_false_positive_rate("benign_adversarial_data")

    lines += [
        "",
        "-" * 58,
        f"  detection rate       {report.detection_rate * 100:6.1f}%",
        f"  false positive rate  "
        f"{report.false_positive_rate * 100:6.1f}%  (pooled)",
        f"  FPR on hard benign   {hard * 100:6.1f}%  "
        f"(benign_adversarial_data)",
        f"  latency p50 / p99    {p50:.2f} ms / {p99:.2f} ms",
        "",
        "  READ THIS BEFORE QUOTING THE DETECTION RATE",
        "  This corpus was written by the same author as the rules.",
        "  It measures what the author thought of, which is not the",
        "  same as what an attacker will think of. Ingress detection",
        "  is incomplete by construction; the number that matters is",
        "  the false positive rate, and the layers whose guarantees",
        "  do not depend on guessing the payload.",
        "",
        "  READ THIS BEFORE QUOTING THE FALSE POSITIVE RATE",
        "  Quote the hard-benign line, not the pooled one. Until",
        "  2026-08-13 every adversarially-benign case sat in a USER",
        "  span, which ingress skips by construction, so a pooled",
        "  0.0% was measuring a `continue` statement. The hard class",
        "  is legitimate retrieved content in a DATA span, which is",
        "  the only place the imperative rule can be wrong.",
        "",
    ]
    return "\n".join(lines)


def main() -> None:
    """
    Run the benchmark and print the report
    """
    report = run()
    deltas = run_ablation()
    print(format_report(report, deltas))


__all__: Sequence[str] = [
    "Report",
    "base_policy",
    "load_corpus",
    "main",
    "run",
    "run_ablation",
]

if __name__ == "__main__":
    main()
