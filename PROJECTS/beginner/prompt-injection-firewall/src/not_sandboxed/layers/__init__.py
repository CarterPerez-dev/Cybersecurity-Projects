"""
©AngelaMos | 2026
__init__.py

The interface of the layers that read a prompt before the model does

NormalizeLayer, IngressLayer, and ProvenanceLayer have this shape, so Firewall
can run all three the same way. ToolAuthLayer and EgressLayer judge what comes
back from the model and have methods of their own.

Key exports:
  Layer - a name, and inspect(), which reports findings and decides nothing

Connects to:
  firewall.py - keeps the three in a dict of Layer
  normalize.py, ingress.py, provenance.py - the layers of this shape
"""

from typing import Protocol

from not_sandboxed.context import Context
from not_sandboxed.policy import Policy
from not_sandboxed.verdict import Finding


class Layer(Protocol):
    """
    One inspection stage, which reports what it found and never
    decides what to do about it
    """

    name: str

    def inspect(
        self,
        ctx: Context,
        policy: Policy,
    ) -> list[Finding]:
        """
        Report every rule that fired against this context
        """
        ...
