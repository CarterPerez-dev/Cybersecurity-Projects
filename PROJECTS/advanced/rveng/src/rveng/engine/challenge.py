"""
©AngelaMos | 2026
challenge.py

The model of a challenge, and the grader that reveals its source

An answer is a number or a text, the name of a symbol, or a patch. The names of
these three categories are written out again in schemas.py and in config.ts of
the frontend, so a change here has to be made there too. grade() returns the
source only for a right answer, and grades nonsense as wrong without an error.

Key exports:
  Challenge - one challenge with its binary, source, answer, and gate
  FoundValue, IdentifiedSymbol, PatchedBytes - the three kinds of answers
  grade(), GradeResult - checks a submission, and what came of it
  normalize_int() - reads 0x539, 539h, and 1337 as the same number

Connects to:
  patch.py - verify_patch() tells whether a patch is the right one
  store.py - builds a Challenge from each folder
  routes.py - grades submissions
"""

from dataclasses import dataclass

from rveng.engine import patch


Category = str
FOUND_VALUE: Category = "found_value"
IDENTIFIED_SYMBOL: Category = "identified_symbol"
PATCHED_BYTES: Category = "patched_bytes"


class AnswerError(ValueError):
    """
    Raised when a submission cannot be interpreted for its category
    """


@dataclass(frozen = True)
class FoundValue:
    """
    The learner must locate a numeric value or a string
    """

    expected: int | str


@dataclass(frozen = True)
class IdentifiedSymbol:
    """
    The learner must name a function, section, or symbol
    """

    name: str


@dataclass(frozen = True)
class PatchedBytes:
    """
    The learner must edit bytes to match a known-good patched target
    """

    offset: int
    known_good: bytes


AnswerSpec = FoundValue | IdentifiedSymbol | PatchedBytes


@dataclass(frozen = True)
class Challenge:
    """
    A curated challenge: a binary, a mission, an answer, and hidden source
    """

    id: str
    module: str
    title: str
    mission: str
    binary: bytes
    source: str
    answer: AnswerSpec
    gate: int | None = None

    @property
    def category(self) -> Category:
        """
        The name of the kind of answer, spelled as in challenge.json
        """
        match self.answer:
            case FoundValue():
                return FOUND_VALUE
            case IdentifiedSymbol():
                return IDENTIFIED_SYMBOL
            case PatchedBytes():
                return PATCHED_BYTES
            case _:
                raise AnswerError("unknown answer spec")


@dataclass(frozen = True)
class GradeResult:
    """
    The outcome of grading, revealing source only when correct
    """

    correct: bool
    message: str
    revealed_source: str | None


def normalize_int(text: str) -> int:
    """
    Parse a submitted integer in hex, trailing-h, or decimal form
    """
    token = text.strip().lower()
    if not token:
        raise AnswerError("empty value")
    if token.startswith("0x"):
        return int(token, 16)
    if token.endswith("h"):
        return int(token[:-1], 16)
    return int(token, 10)


def _grade_found_value(spec: FoundValue, submitted: str) -> bool:
    """
    Compare numbers by their value, and texts without regard to case
    """
    if isinstance(spec.expected, int):
        try:
            return normalize_int(submitted) == spec.expected
        except (AnswerError, ValueError):
            return False
    return submitted.strip().lower() == spec.expected.strip().lower()


def _grade_identified_symbol(spec: IdentifiedSymbol, submitted: str) -> bool:
    """
    Compare names without regard to case
    """
    return submitted.strip().lower() == spec.name.strip().lower()


def _grade_patched_bytes(spec: PatchedBytes, original: bytes, submitted: bytes) -> bool:
    """
    Check that the submitted bytes turn the original into the known-good file
    """
    return patch.verify_patch(original, spec.offset, submitted, spec.known_good)


def grade(challenge: Challenge, submission: str | bytes) -> GradeResult:
    """
    Grade a submission against the challenge answer spec
    """
    spec = challenge.answer
    match spec:
        case FoundValue():
            correct = _grade_found_value(spec, _as_text(submission))
        case IdentifiedSymbol():
            correct = _grade_identified_symbol(spec, _as_text(submission))
        case PatchedBytes():
            try:
                submitted = _as_bytes(submission)
            except AnswerError:
                return GradeResult(False, "invalid patch bytes", None)
            correct = _grade_patched_bytes(spec, challenge.binary, submitted)
        case _:
            raise AnswerError("unknown answer spec")
    if correct:
        return GradeResult(True, "correct", challenge.source)
    return GradeResult(False, "not correct yet", None)


def _as_text(submission: str | bytes) -> str:
    """
    Return a submission as text
    """
    if isinstance(submission, bytes):
        return submission.decode("utf-8", "replace")
    return submission


def _as_bytes(submission: str | bytes) -> bytes:
    """
    Return a submission as bytes, where text is read as hex
    """
    if isinstance(submission, str):
        try:
            return bytes.fromhex(submission.strip().replace(" ", ""))
        except ValueError as exc:
            raise AnswerError("submission is not valid hex") from exc
    return submission
