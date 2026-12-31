"""
©AngelaMos | 2026
normalize.py

Reports what had to be undone before a prompt could be read

Nothing is rewritten, so the model gets the text as it came in. What the user
wrote is checked like a document, and only the operator's own text is left out.
At the default threshold three things block without help from another layer: a
message in the tag block, a direction override, and text not read to the end.

Connects to:
  unicode.py - normalize_unicode(), for hidden and look-alike characters
  unwrap.py - unwrap(), for transport encodings
  firewall.py - runs this layer before the others
"""

from collections.abc import Iterable

from not_sandboxed import config
from not_sandboxed.context import Context, Trust
from not_sandboxed.normalize.unicode import UnicodeResult, normalize_unicode
from not_sandboxed.normalize.unwrap import unwrap
from not_sandboxed.policy import Policy
from not_sandboxed.verdict import Finding


def _disguises(text: str) -> Iterable[Finding]:
    """
    What had to come off before this text could be read, or nothing but
    its size when it is too large to try
    """
    readable = UnicodeResult(text = text)
    if len(text) <= config.MAX_NORMALIZE_BYTES:
        readable = normalize_unicode(text)
    return (*readable.findings, *unwrap(readable.text).findings)


class NormalizeLayer:
    """
    The pre-pass that makes text legible, reporting every transform it
    needed rather than deciding anything
    """

    name = config.LAYER_NORMALIZE

    def inspect(
        self,
        ctx: Context,
        policy: Policy,
    ) -> list[Finding]:
        """
        Report the hiding places found in every span the operator did
        not author
        """
        findings: list[Finding] = []

        for index, span in enumerate(ctx.spans):
            if span.trust is Trust.SYSTEM:
                continue

            for text in span.written:
                for finding in _disguises(text):
                    findings.append(finding.model_copy(update = {"span_index": index}))

        return findings
