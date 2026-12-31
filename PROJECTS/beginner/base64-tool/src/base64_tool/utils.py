"""
©AngelaMos | 2026
utils.py

Input resolution and string/bytes utility functions

Handles the three input sources the CLI accepts: a positional argument, a --file path, or
piped stdin. Input is always read as bytes. Reading it in text mode would translate line
breaks and follow the locale, and either one changes the data. The other functions split
text into lines, prepare untrusted data for a terminal, and check whether decoded bytes
look like human-readable output.

Decoded data can contain terminal escape sequences that move the cursor, clear the
screen, or write to the clipboard, characters that hide something from the reader, and
characters that are drawn wider than Rich counts them and so push a line over a border.
The preview functions turn all of them into visible codes like \\x1b, so previews are
the only form in which decoded data may be printed to a terminal. A preview is a single
line unless multiline is set, which keeps line breaks and tabs as they are.

Key exports:
  resolve_input_bytes() - Returns raw bytes from argument, file, or stdin
  resolve_input_text() - Returns the same input as UTF-8 text without outer whitespace
  nonempty_lines() - Splits a text into its lines, stripped and without empty ones
  truncate() - Truncates a string with "..." if it exceeds the length limit
  escape_unsafe() - Replaces control, invisible, and too wide characters with codes
  safe_text_preview() - Truncates and escapes a string for display
  safe_bytes_preview() - Same for bytes, shown as UTF-8 text or as hex
  is_printable_text() - Returns True if bytes decode to mostly printable characters

Connects to:
  constants.py - imports unsafe characters, cell widths, CUT_MARK, thresholds
  detector.py - imports is_printable_text, nonempty_lines
  peeler.py - imports is_printable_text, nonempty_lines, and the previews
  formatter.py - imports safe_bytes_preview, truncate
  cli.py - imports resolve_input_bytes, resolve_input_text
  test_utils.py - tests nonempty_lines(), the previews, and is_printable_text()
"""

import os
import sys
from pathlib import Path
from unicodedata import east_asian_width

import typer
from rich.cells import cell_len

from base64_tool.constants import (
    CUT_MARK,
    EAST_ASIAN_WIDE,
    INVISIBLE_CHARS,
    MAX_CHAR_CELLS,
    PREVIEW_LENGTH,
    PRINTABLE_RATIO_THRESHOLD,
    UNEVEN_CHARS,
)


def resolve_input_bytes(
    data: str | None,
    file: Path | None,
) -> bytes:
    """
    Reads the input from the file, else from the argument, else from stdin
    """
    if file is not None:
        if not file.exists():
            raise typer.BadParameter(f"File not found: {file}")
        return file.read_bytes()
    if data is not None:
        return os.fsencode(data)
    if sys.stdin is not None and not sys.stdin.isatty():
        return sys.stdin.buffer.read()
    raise typer.BadParameter(
        "No input provided. Pass an argument, use --file, or pipe stdin."
    )


def resolve_input_text(
    data: str | None,
    file: Path | None,
) -> str:
    """
    Reads the input as UTF-8 text, without the whitespace around it
    """
    return resolve_input_bytes(data, file).decode("utf-8").strip()


def nonempty_lines(text: str) -> list[str]:
    """
    Returns the lines of a text that are not empty, without the whitespace around them
    """
    return [line.strip() for line in text.splitlines() if line.strip()]


def truncate(text: str, length: int = PREVIEW_LENGTH) -> str:
    """
    Cuts text that is longer than the given length, and marks the cut with three dots
    """
    if len(text) <= length:
        return text
    return text[: length] + CUT_MARK


def _is_safe(char: str) -> bool:
    """
    Checks whether a character is visible and nowhere drawn wider than Rich counts it
    """
    is_visible = char.isprintable() and char not in INVISIBLE_CHARS
    cells = MAX_CHAR_CELLS if east_asian_width(char) in EAST_ASIAN_WIDE else 1
    return is_visible and cell_len(char) >= cells and char not in UNEVEN_CHARS


def escape_unsafe(text: str, *, multiline: bool) -> str:
    """
    Replaces characters that could deceive a reader or break a line with visible codes
    """
    kept = ""
    if multiline:
        text = text.replace("\r\n", "\n")
        kept = "\n\t"
    return "".join(c if c in kept or _is_safe(c) else ascii(c).strip("'") for c in text)


def safe_text_preview(
    text: str,
    length: int = PREVIEW_LENGTH,
    *,
    multiline: bool = False,
) -> str:
    """
    Returns the beginning of a text, with every unsafe character as a code
    """
    return escape_unsafe(truncate(text, length), multiline = multiline)


def safe_bytes_preview(
    data: bytes,
    length: int = PREVIEW_LENGTH,
    *,
    multiline: bool = False,
) -> str:
    """
    Returns the beginning of data like safe_text_preview() does, or as hex if not UTF-8
    """
    try:
        return safe_text_preview(data.decode("utf-8"), length, multiline = multiline)
    except (UnicodeDecodeError, ValueError):
        return truncate(data.hex(), length)


def is_printable_text(
    data: bytes,
    threshold: float = PRINTABLE_RATIO_THRESHOLD,
) -> bool:
    """
    Checks whether data is UTF-8 text with a large enough share of printable characters
    """
    try:
        text = data.decode("utf-8")
    except (UnicodeDecodeError, ValueError):
        return False
    if not text:
        return False
    printable_count = sum(1 for c in text if c.isprintable() or c in "\n\r\t")
    return (printable_count / len(text)) >= threshold
