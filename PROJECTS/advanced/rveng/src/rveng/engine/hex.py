"""
©AngelaMos | 2026
hex.py

Writes bytes in the layout of hexdump -C

A line has the offset, sixteen bytes in two groups, and the same bytes as text,
with a dot for each one that is not printable ASCII. HexViewer.tsx takes these
lines apart again with a pattern of its own, so a change of the layout has to be
made there too.

Key exports:
  hexdump() - the whole dump as one text
  iter_lines(), HexLine - the dump line by line

Connects to:
  routes.py - returns a part of the target as a dump
  HexViewer.tsx - splits each line into offset, bytes, and text
"""

from collections.abc import Iterator
from dataclasses import dataclass


BYTES_PER_LINE = 16
GROUP_SIZE = 8
NON_PRINTABLE = "."
PRINTABLE_LOW = 0x20
PRINTABLE_HIGH = 0x7E
OFFSET_WIDTH = 8


@dataclass(frozen = True)
class HexLine:
    """
    One rendered line of a hex dump
    """

    offset: int
    data: bytes

    def hex_cells(self) -> str:
        """
        Return the bytes in hex, padded with blanks to the width of a full line
        """
        cells = []
        for index in range(BYTES_PER_LINE):
            if index < len(self.data):
                cells.append(f"{self.data[index]:02x}")
            else:
                cells.append("  ")
            if index == GROUP_SIZE - 1:
                cells.append("")
        return " ".join(cells)

    def ascii_gutter(self) -> str:
        """
        Return the bytes as text, with a dot for each one that is not printable
        """
        chars = []
        for byte in self.data:
            if PRINTABLE_LOW <= byte <= PRINTABLE_HIGH:
                chars.append(chr(byte))
            else:
                chars.append(NON_PRINTABLE)
        return "".join(chars)

    def render(self) -> str:
        """
        Put the offset, the hex, and the text together
        """
        offset = f"{self.offset:0{OFFSET_WIDTH}x}"
        return f"{offset}  {self.hex_cells()}  |{self.ascii_gutter()}|"


def iter_lines(data: bytes, base: int = 0) -> Iterator[HexLine]:
    """
    Yield HexLine rows for data starting at virtual base
    """
    for start in range(0, len(data), BYTES_PER_LINE):
        chunk = data[start : start + BYTES_PER_LINE]
        yield HexLine(offset = base + start, data = chunk)


def hexdump(data: bytes, base: int = 0) -> str:
    """
    Render data as a canonical offset hex dump with ascii gutter
    """
    return "\n".join(line.render() for line in iter_lines(data, base))
