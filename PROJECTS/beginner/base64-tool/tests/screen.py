"""
©AngelaMos | 2026
screen.py

A model of a terminal screen, for tests that have to see what a person sees

A terminal goes on in the next line when a line is full, and the bytes that
it receives do not show that. draw() breaks them into the lines of a screen
with a given width.

Terminals disagree about the width of some characters. widest_cells() gives
each one the most cells it gets in any of these ten: Alacritty, Ghostty,
kitty, Konsole, tmux, VTE, WezTerm, Windows Terminal, xterm, and xterm.js.
double_cells() goes further and stands for a terminal that is set to draw
everything outside ASCII wide.

Key exports:
  draw() - The lines on the screen after a terminal received some bytes
  widest_cells() - Cells of a character in the terminal that draws it widest
  double_cells() - Cells of a character if only ASCII is narrow

Connects to:
  test_terminal.py - draws what b64tool sent to a pseudo-terminal
  test_utils.py - compares widest_cells() with the count of Rich
"""

from collections.abc import Callable
from unicodedata import east_asian_width


WIDE_IN_SOME_TERMINALS = frozenset(
    "\u17a4\u261d\u26f9\u270c\u270d\u2e3a\u2e3b\U0001f3cb\U0001f3cc"
    "\U0001f574\U0001f575\U0001f590\U0001f93b\U0001f946"
).union(
    map(chr,
        range(0x1160,
              0x1200)),
    map(chr,
        range(0x3248,
              0x3250)),
    map(chr,
        range(0xD7B0,
              0xD7FC)),
    map(chr,
        range(0x1F1E6,
              0x1F200)),
)

KHMER_SIGN_BEYYAL = "\u17d8"


def widest_cells(char: str) -> int:
    """
    Returns the most cells that a character gets in any of ten common terminals
    """
    if char == KHMER_SIGN_BEYYAL:
        return 3
    if char in WIDE_IN_SOME_TERMINALS or east_asian_width(char) in "WF":
        return 2
    return 1


def double_cells(char: str) -> int:
    """
    Returns two cells for every character outside ASCII
    """
    return 1 if char.isascii() else 2


def draw(sent: bytes, columns: int, cells: Callable[[str], int]) -> list[str]:
    """
    Returns the lines on the screen after a terminal received text without control codes
    """
    screen: list[str] = []
    for line in sent.decode("utf-8").split("\r\n"):
        assert line.isprintable()
        drawn, used = "", 0
        for char in line:
            if used + cells(char) > columns:
                screen.append(drawn)
                drawn, used = "", 0
            drawn += char
            used += cells(char)
        screen.append(drawn)
    return screen
