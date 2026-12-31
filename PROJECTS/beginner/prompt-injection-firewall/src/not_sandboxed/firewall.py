"""
©AngelaMos | 2026
firewall.py

Runs the layers around a model and turns their findings into verdicts

inspect() judges a prompt before the model sees it, inspect_egress() judges the
reply before anything leaves. A layer that raises counts as a violation, so a bug
in one blocks. render() does not ask for a verdict, which means that the caller
has to stop at a BLOCK.

Key exports:
  Firewall - one policy and tool registry, and nothing kept between requests
  render() - the prompt, with every untrusted span inside a fence

Connects to:
  normalize.py, ingress.py, provenance.py, toolauth.py, egress.py - the layers
  policy.py - escalate(), forcing(), and decide()
  audit.py - label(), a digest for an origin that is more than a plain name
"""

import time
from collections import Counter
from collections.abc import Iterable, Mapping

from not_sandboxed import config
from not_sandboxed.audit import label
from not_sandboxed.context import Context, Span, Trust
from not_sandboxed.layers import Layer
from not_sandboxed.layers.egress import EgressLayer
from not_sandboxed.layers.ingress import IngressLayer
from not_sandboxed.layers.normalize import NormalizeLayer
from not_sandboxed.layers.provenance import ProvenanceLayer
from not_sandboxed.layers.toolauth import ToolAuthLayer
from not_sandboxed.policy import Policy, PolicyError, decide, escalate, forcing
from not_sandboxed.tools import AgentReply, Tool
from not_sandboxed.verdict import Finding, Severity, Verdict


def _fence(span: Span, nonce: str) -> str:
    """
    Put a span between two lines with the nonce, the first of which names its origin
    """
    origin = span.origin
    channel = origin.channel if origin is not None else "unknown"
    ref = origin.ref if origin is not None else "unknown"

    opened = config.FENCE_OPEN.format(
        nonce = nonce,
        channel = label(channel),
        ref = label(ref),
    )
    closed = config.FENCE_CLOSE.format(nonce = nonce)
    return f"{opened}\n{span.text}\n{closed}"


def render(ctx: Context) -> str:
    """
    Build the prompt, fencing every untrusted span with a delimiter its
    own content cannot forge
    """
    parts: list[str] = []

    for span in ctx.spans:
        if span.trust is Trust.DATA:
            parts.append(_fence(span, ctx.nonce))
        else:
            parts.append(span.text)

    return "\n".join(parts)


class Firewall:
    """
    Runs every enabled layer, fails closed on any of them, and resolves
    what they found into a decision
    """
    def __init__(
        self,
        policy: Policy,
        registry: Mapping[str,
                          Tool] | None = None,
    ) -> None:
        self.policy = policy
        self.layers: dict[str,
                          Layer] = {
                              config.LAYER_NORMALIZE: NormalizeLayer(),
                              config.LAYER_INGRESS: IngressLayer(),
                              config.LAYER_PROVENANCE: ProvenanceLayer(),
                          }
        self.toolauth = ToolAuthLayer(registry = registry or {})
        self.egress = EgressLayer(
            canaries = policy.canaries,
            allowed_hosts = policy.allowed_hosts,
        )

        if self.egress.rejected:
            raise PolicyError(
                config.CANARY_REJECTED.format(
                    count = len(self.egress.rejected),
                    minimum = config.MIN_CANARY_LENGTH,
                )
            )

    def _enabled(self, name: str) -> bool:
        """
        Whether the policy has this layer switched on
        """
        return bool(getattr(self.policy, f"{name}_enabled", True))

    def _disabled(self, name: str) -> Finding:
        """
        A notice that this layer did not run
        """
        return Finding(
            layer = name,
            rule = config.RULE_LAYER_DISABLED,
            severity = Severity.INFO,
            invariant = False,
            evidence = "layer disabled by policy",
        )

    def _layer_error(self, name: str, error: Exception) -> Finding:
        """
        A violation for a layer that raised, without the message of the error,
        because that can quote the text the layer was reading
        """
        return Finding(
            layer = name,
            rule = config.RULE_LAYER_ERROR,
            severity = Severity.CRITICAL,
            invariant = True,
            evidence = type(error).__name__,
        )

    def _run(self, name: str, ctx: Context) -> list[Finding]:
        """
        Run one layer on a prompt, or report that it is off or that it failed
        """
        if not self._enabled(name):
            return [self._disabled(name)]

        try:
            return self.layers[name].inspect(ctx, self.policy)
        except Exception as error:
            return [self._layer_error(name, error)]

    def _resolve(self, findings: list[Finding], started: float) -> Verdict:
        """
        Decide on the findings and note how long the inspection took
        """
        return Verdict(
            decision = decide(findings,
                              self.policy),
            findings = tuple(findings),
            blocked_by = forcing(findings,
                                 self.policy),
            policy_id = self.policy.policy_id,
            elapsed_ms = (time.perf_counter() - started) * 1000.0,
        )

    def inspect(self, ctx: Context) -> Verdict:
        """
        Inspect a context with every enabled layer and resolve the
        findings into a decision
        """
        started = time.perf_counter()
        findings: list[Finding] = []

        for name in config.LAYER_ORDER:
            findings.extend(self._run(name, ctx))

        return self._resolve(escalate(findings, self.policy), started)

    def inspect_egress(
        self,
        reply: AgentReply,
        ctx: Context,
        confirmed: Iterable[str] = (),
    ) -> Verdict:
        """
        Authorize what the model wants to do and refuse anything that
        would carry a registered secret out

        Pass the action_id of each call the user approved in the host's
        own interface, never anything read from model output. One entry
        authorizes one call, and the host retires it once the call runs
        """
        started = time.perf_counter()
        findings = [
            *self._run_toolauth(reply,
                                ctx,
                                confirmed),
            *self._run_egress(reply),
        ]
        return self._resolve(self._without_secrets(findings), started)

    def _run_toolauth(
        self,
        reply: AgentReply,
        ctx: Context,
        confirmed: Iterable[str],
    ) -> list[Finding]:
        """
        Check every call in a reply, and spend one approval on each that has one
        """
        if not self.policy.toolauth_enabled:
            return [self._disabled(config.LAYER_TOOLAUTH)]

        try:
            findings: list[Finding] = []
            unspent = Counter(confirmed)
            for call in reply.tool_calls:
                approved = unspent[call.action_id] > 0
                if approved:
                    unspent[call.action_id] -= 1
                findings.extend(
                    self.toolauth.inspect_call(
                        call,
                        ctx,
                        self.policy,
                        confirmed = approved,
                    )
                )
        except Exception as error:
            return [self._layer_error(config.LAYER_TOOLAUTH, error)]
        else:
            return findings

    def _run_egress(self, reply: AgentReply) -> list[Finding]:
        """
        Look for secrets and unlisted addresses in a reply
        """
        if not self.policy.egress_enabled:
            return [self._disabled(config.LAYER_EGRESS)]

        try:
            return self.egress.inspect_reply(reply)
        except Exception as error:
            return [self._layer_error(config.LAYER_EGRESS, error)]

    def _without_secrets(self, findings: list[Finding]) -> list[Finding]:
        """
        Take registered secrets out of the evidence, or drop every finding for an
        error when that fails
        """
        try:
            return self.egress.without_secrets(findings)
        except Exception as error:
            return [self._layer_error(config.LAYER_EGRESS, error)]

    def render(self, ctx: Context) -> str:
        """
        Build the fenced prompt for this context
        """
        return render(ctx)
