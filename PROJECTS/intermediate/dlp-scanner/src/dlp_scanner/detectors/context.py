"""
©AngelaMos | 2026
context.py

Raises the score of a match by what stands around it

A keyword such as "ssn" near a match adds a boost that fades with the
distance. That is counted in tokens up to the edge of the context window,
and only the nearest keyword counts, so repeating one does not help. A
match can also get a fixed boost from another rule that matched something
else less than 500 characters away.

Key exports:
  apply_context_boost() - raises the scores of the matches in one text
  KeywordIndex - distance from a match to its nearest keyword

Connects to:
  registry.py - calls apply_context_boost() after matching
  base.py - DetectorMatch
  constants.py - size of the boosts, the window, and the distance
"""

import re
from bisect import bisect_left, bisect_right
from dataclasses import replace
from functools import cache

from dlp_scanner.constants import (
    CONTEXT_BOOST_MAX,
    CONTEXT_BOOST_MIN,
    CONTEXT_BOOST_MIN_FLOOR,
    COOCCURRENCE_BOOST,
    COOCCURRENCE_DISTANCE_CHARS,
    DEFAULT_CONTEXT_WINDOW_TOKENS,
    DEFAULT_MIN_CONFIDENCE,
)
from dlp_scanner.detectors.base import DetectorMatch


TOKEN = re.compile(r"[^\s,;&<>]+")
KEYWORD_SEPARATOR = re.compile(r"[\s_\-]+")

LETTER: str = r"[^\W\d_]"
WORD_EDGE: str = (
    rf"(?:(?<!{LETTER})|(?!{LETTER})"
    r"|(?<=[a-z])(?=[A-Z])"
    r"|(?<=[A-Z])(?=[A-Z][a-z]))"
)


class KeywordIndex:
    """
    Tells how far the nearest context keyword is from a match in one text

    The distance is counted in tokens. Compact JSON, form data and XML have
    no spaces, so a token also ends where one of their fields does
    """
    def __init__(self, text: str) -> None:
        self._text = text
        self._token_starts = [m.start() for m in TOKEN.finditer(text)]
        self._found: dict[tuple[str, ...], tuple[list[int], list[int]]] = {}

    def distance(self, match: DetectorMatch) -> int | None:
        """
        Count the tokens from a match to the nearest keyword outside it
        """
        starts, ends = self._find(tuple(match.context_keywords))
        before = bisect_right(ends, match.start) - 1
        after = bisect_left(starts, match.end)

        distances: list[int] = []
        if before >= 0:
            distances.append(self._token(match.start) - self._token(ends[before] - 1))
        if after < len(starts):
            distances.append(self._token(starts[after]) - self._token(match.end - 1))
        return min(distances, default = None)

    def _find(self, keywords: tuple[str, ...]) -> tuple[list[int], list[int]]:
        """
        Locate every occurrence of a set of keywords once per text
        """
        if keywords not in self._found:
            spans = [m.span() for m in _keyword_pattern(keywords).finditer(self._text)]
            self._found[keywords] = (
                [start for start, _ in spans],
                [end for _, end in spans],
            )
        return self._found[keywords]

    def _token(self, offset: int) -> int:
        """
        Number the token that covers a character offset
        """
        return bisect_right(self._token_starts, offset)


def apply_context_boost(
    text: str,
    matches: list[DetectorMatch],
    window_tokens: int = DEFAULT_CONTEXT_WINDOW_TOKENS,
) -> list[DetectorMatch]:
    """
    Boost match scores based on nearby context keywords
    """
    if not matches:
        return matches

    index = KeywordIndex(text)
    boosted: list[DetectorMatch] = []

    for match in matches:
        boost = (
            _keyword_boost(index.distance(match),
                           window_tokens) if match.context_keywords else 0.0
        )
        if boost == 0:
            boosted.append(match)
            continue

        new_score = min(1.0, match.score + match.pending_boost + boost)
        boosted.append(
            replace(
                match,
                score = max(new_score,
                            CONTEXT_BOOST_MIN_FLOOR),
                pending_boost = 0.0,
            )
        )

    return _apply_cooccurrence_boost(boosted)


@cache
def _keyword_pattern(keywords: tuple[str, ...]) -> re.Pattern[str]:
    """
    Compile keywords to match as whole words in any label spelling
    """
    spellings = {
        r"[\s_\-]*".join(re.escape(part)
                         for part in KEYWORD_SEPARATOR.split(keyword))
        for keyword in keywords
    }
    longest_first = "|".join(sorted(spellings, key = len, reverse = True))
    return re.compile(rf"{WORD_EDGE}(?i:(?:{longest_first})s?){WORD_EDGE}")


def _keyword_boost(distance: int | None, window_tokens: int) -> float:
    """
    Fade the boost from its maximum to its minimum across the window
    """
    if distance is None or distance > window_tokens:
        return 0.0

    fade = distance / max(1, window_tokens)
    return CONTEXT_BOOST_MAX - (CONTEXT_BOOST_MAX - CONTEXT_BOOST_MIN) * fade


def _apply_cooccurrence_boost(
    matches: list[DetectorMatch],
) -> list[DetectorMatch]:
    """
    Boost scores when multiple PII types appear near each other

    At the default min_confidence, only a match that would be reported by
    itself counts as evidence for its neighbors, and a number still waiting
    for a keyword stays unreported whatever is beside it
    """
    witnesses = sorted(
        (m for m in matches if m.score >= DEFAULT_MIN_CONFIDENCE),
        key = lambda m: m.start,
    )
    starts = [witness.start for witness in witnesses]

    return [
        replace(match,
                score = min(1.0,
                            match.score + COOCCURRENCE_BOOST))
        if _has_witness(match,
                        witnesses,
                        starts) else match for match in matches
    ]


def _has_witness(
    match: DetectorMatch,
    witnesses: list[DetectorMatch],
    starts: list[int],
) -> bool:
    """
    Look for a different rule that matched other characters nearby
    """
    if match.boost_needs_context and match.score < DEFAULT_MIN_CONFIDENCE:
        return False

    low = bisect_right(starts, match.start - COOCCURRENCE_DISTANCE_CHARS)
    high = bisect_left(starts, match.start + COOCCURRENCE_DISTANCE_CHARS)
    return any(
        witness.rule_id != match.rule_id and
        (witness.end <= match.start or witness.start >= match.end)
        for witness in witnesses[low : high]
    )
