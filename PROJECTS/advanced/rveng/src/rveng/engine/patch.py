"""
©AngelaMos | 2026
patch.py

Writes patches into a copy of a file and compares the result

A patched file is never run, so a patch is judged by its bytes. verify_patch()
writes the submitted ones into a copy of the original and compares that copy
with the known-good file. Other bytes with the same effect are therefore wrong.
A patch never changes the length of a file.

Key exports:
  apply() - returns a copy with new bytes at an offset
  verify_patch() - whether a submission gives the known-good file
  diff(), ByteDiff - the bytes in which two files differ, used only by the tests
  PatchError - the patch does not fit into the file, or two lengths differ

Connects to:
  challenge.py - grades patches with verify_patch()
  store.py - makes the known-good file with apply()
"""

from dataclasses import dataclass


class PatchError(ValueError):
    """
    Raised when a patch cannot be applied within bounds
    """


@dataclass(frozen = True)
class ByteDiff:
    """
    A single differing byte between two equal-length buffers
    """

    offset: int
    before: int
    after: int


def diff(original: bytes, modified: bytes) -> list[ByteDiff]:
    """
    Return the per-byte differences between two equal-length buffers
    """
    if len(original) != len(modified):
        raise PatchError("buffers differ in length")
    out = []
    for offset, (a, b) in enumerate(zip(original, modified, strict = True)):
        if a != b:
            out.append(ByteDiff(offset = offset, before = a, after = b))
    return out


def apply(original: bytes, offset: int, new_bytes: bytes) -> bytes:
    """
    Return original with new_bytes written at offset, length preserved
    """
    if offset < 0 or offset + len(new_bytes) > len(original):
        raise PatchError("patch out of bounds")
    return (original[: offset] + new_bytes + original[offset + len(new_bytes):])


def verify_patch(
    original: bytes,
    offset: int,
    submitted: bytes,
    known_good: bytes
) -> bool:
    """
    True when applying submitted at offset reproduces the known-good target
    """
    try:
        return apply(original, offset, submitted) == known_good
    except PatchError:
        return False
