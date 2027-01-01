"""
©AngelaMos | 2026
provenance.py

Refuses a document that contains the nonce of its own fence

render() puts each document between two lines with a random nonce, which its
author has no way to know. A document that contains it, written out or encoded,
could close the fence early, and the text behind that would look like it came
from the operator.

Connects to:
  firewall.py - render() writes the fences, and Firewall runs the layer
  views.py - readings() and skeleton(), which find the nonce in a disguise
  context.py - Context, which draws the nonce
"""

from not_sandboxed import config
from not_sandboxed.context import Context, Trust
from not_sandboxed.normalize.views import readings, skeleton
from not_sandboxed.policy import Policy
from not_sandboxed.verdict import Finding, Severity


class ProvenanceLayer:
    """
    The boundary between data and instruction, enforced by a delimiter
    the data cannot predict
    """

    name = config.LAYER_PROVENANCE

    def inspect(
        self,
        ctx: Context,
        policy: Policy,
    ) -> list[Finding]:
        """
        Refuse any untrusted span that contains this request's fence
        nonce, which it has no legitimate way to know
        """
        findings: list[Finding] = []
        needle = skeleton(ctx.nonce)

        for index, span in enumerate(ctx.spans):
            if span.trust is not Trust.DATA:
                continue
            if any(self._carries(text, needle) for text in span.written):
                findings.append(
                    Finding(
                        layer = config.LAYER_PROVENANCE,
                        rule = config.RULE_NONCE_FORGERY,
                        severity = Severity.CRITICAL,
                        invariant = True,
                        span_index = index,
                        evidence = "fence nonce present in DATA",
                    )
                )

        return findings

    def _carries(self, text: str, needle: str) -> bool:
        """
        Whether any reading of this text contains the nonce
        """
        return any(
            needle in skeleton(reading)
            for reading in readings(text, config.MAX_INGRESS_VARIANTS).texts
        )
