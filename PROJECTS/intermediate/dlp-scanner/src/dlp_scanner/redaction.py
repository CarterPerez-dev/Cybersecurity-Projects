"""
©AngelaMos | 2026
redaction.py

Report snippets that hide what was found

A snippet quotes a match with 20 characters on either side. The partial
style keeps the end of a value readable, or the domain of an email
address, and hides other values of up to 8 characters completely. It also
masks every other match around it and every word that could be a value,
because one secret often stands beside the next. full shows no text at
all, and none hides nothing.

Key exports:
  Redactor - writes the snippets for one text
  REDACTED_LABEL - what stands in for a hidden value

Connects to:
  scoring.py - builds one Redactor for each text
  exfiltration.py - uses REDACTED_LABEL for its evidence
  constants.py - RedactionStyle
"""

import re
from collections.abc import Iterable

from dlp_scanner.constants import RedactionStyle


REDACTED_LABEL: str = "[REDACTED]"
MASK_CHAR: str = "*"
SNIPPET_CONTEXT_CHARS: int = 20
OPAQUE_TOKEN_LENGTH: int = 16

SENSITIVE_TOKEN = re.compile(rf"\S*[\d@]\S*|\S{{{OPAQUE_TOKEN_LENGTH},}}")

Span = tuple[int, int]


class Redactor:
    """
    Writes report snippets for the matches found in one text
    """
    def __init__(
        self,
        text: str,
        spans: Iterable[Span],
        style: RedactionStyle,
    ) -> None:
        self._text = text
        self._style = style
        self._context = _mask_values(text, spans) if style == "partial" else text

    def snippet(self, start: int, end: int) -> str:
        """
        Quote one match and its surroundings as far as the style allows
        """
        if self._style == "full":
            return REDACTED_LABEL

        value = self._text[start : end]
        if self._style == "partial":
            value = _partial_redact(value)

        context_start = max(0, start - SNIPPET_CONTEXT_CHARS)
        context_end = min(len(self._text), end + SNIPPET_CONTEXT_CHARS)
        prefix = self._context[context_start : start].replace("\n", " ").lstrip()
        suffix = self._context[end : context_end].replace("\n", " ").rstrip()

        before = "..." if context_start > 0 else ""
        after = "..." if context_end < len(self._text) else ""
        return f"{before}{prefix}{value}{suffix}{after}"


def _mask_values(text: str, spans: Iterable[Span]) -> str:
    """
    Blank out every match and every other word that could be a value

    A word counts as a possible value when it holds a digit or an @, or is
    too long for an ordinary label
    """
    masked = SENSITIVE_TOKEN.sub(lambda word: MASK_CHAR * len(word.group()), text)

    parts: list[str] = []
    position = 0
    for start, end in sorted(spans):
        if end <= position:
            continue
        hidden_from = max(start, position)
        parts.append(masked[position : hidden_from])
        parts.append(MASK_CHAR * (end - hidden_from))
        position = end
    parts.append(masked[position :])

    return "".join(parts)


def _partial_redact(value: str) -> str:
    """
    Partially mask a value, keeping the last few chars visible
    """
    stripped = value.replace("-", "").replace(" ", "")

    if len(stripped) >= 9 and stripped.isdigit():
        return MASK_CHAR * (len(value) - 4) + value[-4 :]

    if "@" in value:
        local, domain = value.rsplit("@", maxsplit = 1)
        shown = local[0] if len(local) > 1 else ""
        return f"{shown.ljust(len(local), MASK_CHAR)}@{domain}"

    if len(value) > 8:
        visible = max(4, len(value) // 4)
        return (MASK_CHAR * (len(value) - visible) + value[-visible :])

    return MASK_CHAR * len(value)
