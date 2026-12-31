"""
©AngelaMos | 2026
views.py

What a text says once its disguises and encodings are undone, in any order

readings() applies each view to every result it gets, because nobody knows the
order in which they were stacked. complete is False when something was too large
to decode. It stays True when the number of readings runs out, which happens to
ordinary source code, so a search that finds nothing proves nothing.

Key exports:
  readings() - the text and all that was derived from it, as Readings
  skeleton() - letters and digits without case, with 0 as O, and 1 and I as l

Connects to:
  ingress.py, provenance.py, egress.py - search the readings
  encodings.py - folds the shapes of a secret with skeleton()
  unicode.py, unwrap.py - do the normalizing and the decoding
"""

import codecs
import re
from collections.abc import Callable
from typing import Final, NamedTuple

from not_sandboxed import config
from not_sandboxed.normalize.unicode import normalize_unicode
from not_sandboxed.normalize.unwrap import DecodeBudgetError, embedded_decodes, peel


_SPACED_LETTERS: Final = re.compile(config.SPACED_LETTERS_PATTERN)
_NOT_READ: Final = dict.fromkeys(
    map(ord,
        config.SEPARATOR_CHARS | config.ZERO_WIDTH_CHARS)
)
_SHARED_SHAPES: Final = str.maketrans(config.SHARED_SHAPES)


class Readings(NamedTuple):
    """
    What a text can be read as, and whether all of it, and every blob
    found on the way, was small enough to decode to the end
    """

    texts: set[str]
    complete: bool


def strip_separators(text: str) -> str:
    """
    Drop the characters an attacker inserts to break a literal match,
    keeping the structural characters a decoder still needs
    """
    return text.translate(_NOT_READ)


def strip_noise(text: str) -> str:
    """
    Keep only the letters and digits a reader can see, which is the most
    aggressive reading and the one a separated secret survives

    Unicode counts a few characters that are never drawn as letters
    """
    return "".join(filter(str.isalnum, strip_separators(text)))


def skeleton(text: str) -> str:
    """
    What two texts are compared by, which is their letters and digits
    without case, and without telling apart the ones drawn alike
    """
    return strip_noise(text).casefold().translate(_SHARED_SHAPES)


def _rejoined(text: str) -> str:
    """
    Close up letters written one at a time and leave the prose around
    them alone, so that what they spell keeps its edges
    """
    return _SPACED_LETTERS.sub(lambda run: run[0][:: 1 + len(run["gap"])], text)


def _rot13(text: str) -> str:
    """
    The text with every letter moved half the alphabet along
    """
    return codecs.encode(text, "rot13")


def _normalized(text: str) -> str:
    """
    The text without its disguises, which can be many times longer,
    because one character may stand for a whole phrase
    """
    normalized = normalize_unicode(text).text
    if len(normalized) > config.MAX_NORMALIZE_BYTES:
        raise DecodeBudgetError
    return normalized


def _unwrapped(text: str) -> str:
    """
    The text without the transport encodings around all of it
    """
    return peel(text)[0]


def _embedded(text: str, max_runs: int | None = config.MAX_DERIVED_RUNS) -> str:
    """
    The blobs inside a text one after another, apart enough for each to
    start a sentence and close enough for one to finish another's
    """
    return config.BLOB_SEPARATOR.join(embedded_decodes(text, max_runs))


def _reversed(text: str) -> str:
    """
    The text written backwards
    """
    return text[::-1]


_VIEWS: Final[tuple[Callable[[str],
                             str],
                    ...]] = (
                        _normalized,
                        _unwrapped,
                        _embedded,
                        _rejoined,
                        strip_separators,
                        strip_noise,
                        _rot13,
                        _reversed,
                    )


def readings(text: str, max_variants: int) -> Readings:
    """
    Every reading of this text reachable by undoing separators,
    reversal, rot13, and transport encodings in any order

    A fixed pipeline cannot do this: base64 of a dashed secret needs
    decode before strip, and a dashed base64 secret needs strip before
    decode, so the search has to close over the orderings

    Every blob in the text itself is decoded. A reading derived from it
    has only its first runs tried, which keeps a text made of harmless
    blobs from costing more with each round. A text too large to decode
    is only read as it is written, and a reading that grows too large is
    left out
    """
    if len(text) > config.MAX_NORMALIZE_BYTES:
        return Readings({text}, complete = False)

    seen = {text}
    frontier = [text]
    complete = True

    try:
        decoded = _embedded(text, max_runs = None)
    except DecodeBudgetError:
        complete = False
    else:
        if decoded:
            seen.add(decoded)
            frontier.append(decoded)

    for _ in range(config.MAX_VARIANT_ROUNDS):
        produced: list[str] = []
        for candidate in frontier:
            for view in _VIEWS:
                try:
                    derived = view(candidate)
                except DecodeBudgetError:
                    complete = False
                    continue
                if derived and derived not in seen:
                    seen.add(derived)
                    produced.append(derived)
                if len(seen) >= max_variants:
                    return Readings(seen, complete)
        if not produced:
            break
        frontier = produced

    return Readings(seen, complete)
