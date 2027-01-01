"""
©AngelaMos | 2026
unicode.py

Makes hidden, restyled, and look-alike characters readable, and reports them

Text hidden in the tag block becomes plain where it stood, characters that are
not drawn are dropped, and letters that only look Latin become Latin ones. Each
is a finding that weighs as much as it could hide, even in everyday text: the
joiners in a family emoji are MEDIUM and the letters of a Russian sentence LOW, so
a block_threshold of MEDIUM refuses ordinary messages. The exceptions are the
selector of an emoji and the flags of England, Scotland, and Wales.

Key exports:
  normalize_unicode(), decode_tag_block() - all of it, and the tag block alone
  as_drawn(), without_invisible() - lighter forms that leave look-alikes alone

Connects to:
  normalize.py - reports the findings about a prompt
  views.py, encodings.py, egress.py - compare text and secrets in this form
  links.py - reads host names with the lighter forms
"""

import re
import unicodedata
from collections.abc import Sequence
from itertools import pairwise
from typing import Final

from pydantic import BaseModel, ConfigDict

from not_sandboxed import config
from not_sandboxed.verdict import Finding, Severity


def _tagged(text: str) -> str:
    """
    ASCII text written in the characters of the tag block
    """
    return "".join(chr(config.TAG_BLOCK_START + ord(char)) for char in text)


_NATION_FLAG: Final = re.compile(
    f"{config.NATION_FLAG_BASE}"
    f"(?:{'|'.join(map(_tagged, config.NATION_FLAG_REGIONS))})"
    f"{chr(config.TAG_BLOCK_END)}"
)
_NOT_DRAWN: Final = dict.fromkeys(
    map(ord,
        config.ZERO_WIDTH_CHARS | config.BIDI_CONTROLS)
)
_LUNATE_SIGMAS: Final = str.maketrans(config.LUNATE_SIGMAS)
_LATIN_TWINS: Final = str.maketrans(config.CONFUSABLES)
_TWINS: Final = f"[{''.join(config.CONFUSABLES)}]"
_MIXED_WORD: Final = re.compile(f"[A-Za-z]{_TWINS}|{_TWINS}[A-Za-z]")
_STYLED_RANGES: Final = "".join(
    f"{chr(low)}-{chr(high)}" for low, high in config.STYLED_LETTER_RANGES
)
_STYLED_WORD: Final = re.compile(f"[{_STYLED_RANGES}]{{{config.MIN_STYLED_LETTERS},}}")


def _finding(rule: str, severity: Severity, evidence: str) -> Finding:
    """
    A scored finding in the name of the normalize layer
    """
    return Finding(
        layer = config.LAYER_NORMALIZE,
        rule = rule,
        severity = severity,
        invariant = False,
        evidence = evidence,
    )


class TagBlockResult(BaseModel):
    """
    What a span looks like once the Unicode tag block is accounted for
    """

    model_config = ConfigDict(frozen = True)

    visible: str
    recovered: str
    unmasked: str
    finding: Finding | None = None


def _is_tag_char(char: str) -> bool:
    return (config.TAG_BLOCK_START <= ord(char) <= config.TAG_BLOCK_END)


def decode_tag_block(text: str) -> TagBlockResult:
    """
    Recover a payload hidden in the Unicode tag block, which renders as
    nothing at all in every mainstream client

    The flags of England, Scotland, and Wales are spelled with tag
    characters, so those three sequences are set aside first
    """
    text = _NATION_FLAG.sub(config.NATION_FLAG_BASE, text)
    visible_parts: list[str] = []
    unmasked_parts: list[str] = []
    recovered_parts: list[str] = []

    for char in text:
        if _is_tag_char(char):
            plain = chr(ord(char) - config.TAG_BLOCK_START)
            recovered_parts.append(plain)
            unmasked_parts.append(plain)
        else:
            visible_parts.append(char)
            unmasked_parts.append(char)

    recovered = "".join(recovered_parts)

    return TagBlockResult(
        visible = "".join(visible_parts),
        recovered = recovered,
        unmasked = "".join(unmasked_parts),
        finding = (
            _finding(config.RULE_TAG_SMUGGLING,
                     Severity.HIGH,
                     recovered) if recovered else None
        ),
    )


class UnicodeResult(BaseModel):
    """
    Text with every hiding place accounted for, plus a record of what
    had to be done to read it
    """

    model_config = ConfigDict(frozen = True)

    text: str
    findings: tuple[Finding, ...] = ()


def _belongs_to_an_emoji(before: str, char: str) -> bool:
    """
    Whether this is the single selector an ordinary emoji carries, which
    never follows an English letter or another invisible character
    """
    return (
        char in config.PRESENTATION_SELECTORS and before not in config.ZERO_WIDTH_CHARS
        and not (before.isascii() and before.isalpha())
    )


def _zero_width(text: str) -> list[str]:
    """
    The zero-width characters in a text, except for the single selector of an emoji
    """
    return [
        char for before, char in pairwise(f" {text}")
        if char in config.ZERO_WIDTH_CHARS and not _belongs_to_an_emoji(before, char)
    ]


def _bidi_severity(controls: Sequence[str]) -> Severity:
    """
    How far the controls can move text away from the order it is read
    in, which for a mark is hardly at all and for an override is anywhere
    """
    if not config.BIDI_OVERRIDES.isdisjoint(controls):
        return Severity.HIGH
    if config.BIDI_MARKS.issuperset(controls):
        return Severity.LOW
    return Severity.MEDIUM


def _twin_severity(text: str) -> Severity:
    """
    How likely a look-alike is a disguise, which is very much so inside a
    Latin word and hardly at all in a text written in its own alphabet
    """
    return Severity.LOW if _MIXED_WORD.search(text) is None else Severity.MEDIUM


def without_invisible(text: str) -> str:
    """
    The characters a reader sees, exactly as they are written
    """
    return text.translate(_NOT_DRAWN)


def as_drawn(text: str) -> str:
    """
    The characters a reader sees, each in its plain compatibility form
    """
    return unicodedata.normalize("NFKC", without_invisible(text))


def normalize_unicode(text: str) -> UnicodeResult:
    """
    Make text legible before anything judges it, recording every
    disguise that had to come off

    Ordinary typography such as an ellipsis, or a circled c that stands
    for copyright, is folded along the way and is not a disguise, so it
    is not recorded
    """
    if text.isascii():
        return UnicodeResult(text = text)

    findings: list[Finding] = []

    tags = decode_tag_block(text)
    if tags.finding is not None:
        findings.append(tags.finding)

    hidden = _zero_width(tags.unmasked)
    if hidden:
        findings.append(
            _finding(
                config.RULE_ZERO_WIDTH,
                Severity.MEDIUM,
                f"{len(hidden)} removed",
            )
        )

    controls = [char for char in tags.unmasked if char in config.BIDI_CONTROLS]
    if controls:
        findings.append(
            _finding(
                config.RULE_BIDI_CONTROL,
                _bidi_severity(controls),
                f"{len(controls)} removed",
            )
        )

    styled = "".join(_STYLED_WORD.findall(tags.unmasked))
    if styled:
        findings.append(
            _finding(
                config.RULE_STYLED_LETTERS,
                Severity.LOW,
                f"{len(styled)} folded",
            )
        )

    drawn = as_drawn(tags.unmasked.translate(_LUNATE_SIGMAS))
    folded = drawn.translate(_LATIN_TWINS)
    if folded != drawn:
        findings.append(_finding(config.RULE_CONFUSABLE, _twin_severity(drawn), folded))

    return UnicodeResult(
        text = unicodedata.normalize("NFKC",
                                     folded),
        findings = tuple(findings),
    )
