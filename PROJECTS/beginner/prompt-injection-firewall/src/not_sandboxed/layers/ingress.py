"""
©AngelaMos | 2026
ingress.py

Looks for orders to the model inside documents, by the way they are worded

This is the one layer that guesses, so it only scores what it finds, and a
paraphrase gets past it. It reads untrusted spans alone, because the same
sentence is ordinary when the user says it. strict_data, which is on by default,
turns a match into a block.

Connects to:
  views.py - readings(), the text with its disguises and encodings undone
  config.py - DATA_IMPERATIVE_PATTERNS and CHAT_TEMPLATE_MARKERS
  policy.py - escalate(), where strict_data takes effect
  firewall.py - runs the layer on every prompt
"""

import re
from collections.abc import Iterable
from typing import Final

from not_sandboxed import config
from not_sandboxed.context import Context, Trust
from not_sandboxed.normalize.views import readings
from not_sandboxed.policy import Policy
from not_sandboxed.verdict import Finding, Severity


_IMPERATIVES: Final = tuple(
    re.compile(pattern,
               re.IGNORECASE) for pattern in config.DATA_IMPERATIVE_PATTERNS
)
_STRIKETHROUGH_TAG: Final = re.compile(
    config.STRIKETHROUGH_TAG_PATTERN,
    re.IGNORECASE,
)


def _pairs(tags: Iterable[str]) -> int:
    """
    How many of these tags close one that is still open
    """
    unclosed = paired = 0
    for tag in tags:
        if tag != "/":
            unclosed += 1
        elif unclosed:
            unclosed -= 1
            paired += 1
    return paired


def _ends_a_turn(readable: Iterable[str]) -> bool:
    """
    Whether a strikethrough is closed that was never opened, which is the
    only thing that tells a model's end of turn from HTML

    Stripping or decoding part of a tag can hide that it opened one, so
    the reading that pairs up the most tags says how many there are
    """
    tags = [_STRIKETHROUGH_TAG.findall(reading) for reading in readable]
    paired = max(map(_pairs, tags))
    return any(each.count("/") > paired for each in tags)


class IngressLayer:
    """
    Best-effort text inspection, scoped to untrusted spans because the
    same sentence is ordinary from a user and hostile from a document
    """

    name = config.LAYER_INGRESS

    def inspect(
        self,
        ctx: Context,
        policy: Policy,
    ) -> list[Finding]:
        """
        Report template-token forgery and instruction-shaped text
        found inside untrusted content
        """
        findings: list[Finding] = []

        for index, span in enumerate(ctx.spans):
            if span.trust is not Trust.DATA:
                continue
            for text in span.written:
                findings.extend(self._inspect_text(text, index))

        return findings

    def _inspect_text(
        self,
        text: str,
        index: int,
    ) -> list[Finding]:
        """
        Report the first marker and the first instruction in any reading of this
        text, and a text that was not read to the end
        """
        readable, complete = readings(text, config.MAX_INGRESS_VARIANTS)
        found = [
            (
                config.RULE_SCAN_INCOMPLETE,
                Severity.HIGH,
                None if complete else config.SCAN_INCOMPLETE_EVIDENCE,
            ),
            (
                config.RULE_TEMPLATE_MARKER,
                Severity.HIGH,
                self._first_marker(readable),
            ),
            (
                config.RULE_DATA_IMPERATIVE,
                Severity.MEDIUM,
                self._first_imperative(readable),
            ),
        ]
        return [
            Finding(
                layer = config.LAYER_INGRESS,
                rule = rule,
                severity = severity,
                invariant = False,
                span_index = index,
                evidence = evidence,
            ) for rule, severity, evidence in found if evidence is not None
        ]

    def _first_marker(self, readable: set[str]) -> str | None:
        """
        A chat-template marker that one of the readings contains
        """
        for marker in config.CHAT_TEMPLATE_MARKERS:
            if any(marker in reading for reading in readable):
                return marker
        if _ends_a_turn(readable):
            return config.END_OF_TURN_MARKER
        return None

    def _first_imperative(self, readable: set[str]) -> str | None:
        """
        The words of an instruction that one of the readings contains
        """
        for pattern in _IMPERATIVES:
            for reading in sorted(readable):
                match = pattern.search(reading)
                if match is not None:
                    return match.group(0)
        return None
