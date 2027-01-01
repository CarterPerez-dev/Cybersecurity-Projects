"""
©AngelaMos | 2026
tables.py

Puts the column heading in front of every cell of a table

A column of 9-digit numbers means nothing without its heading, and that
stands only at the top. label_rows() repeats it in every row, so that it
counts as context for each cell. The headings can be in any of the first
20 rows, because many spreadsheets start with a title. chunk_rows() keeps
count of the lines in the file, with the line breaks inside of cells.

Key exports:
  label_rows() - text of each row, with the headings in it
  chunk_rows() - groups that text into TextChunks

Connects to:
  structured.py - CSV and TSV files
  office.py - sheets and Word tables
  plaintext.py - batch_lines() sizes the chunks
"""

import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import replace
from itertools import zip_longest

from dlp_scanner.extractors.plaintext import batch_lines
from dlp_scanner.models import Location, TextChunk


CELL_SEPARATOR: str = " | "
HEADING = re.compile(r"[^\W\d][^\d@]{0,60}\d{0,3}")
HEADING_SEARCH_ROWS: int = 20


def label_rows(rows: Iterable[Sequence[str]]) -> Iterator[str]:
    """
    Join the cells of each row, naming every cell after its column heading

    The headings are not always in the first row, since many spreadsheets
    start with a title or a few lines about the report
    """
    headings: list[str] = []

    for number, cells in enumerate(rows):
        yield CELL_SEPARATOR.join(
            f"{heading}: {cell}" if heading else cell
            for heading, cell in zip_longest(headings, cells, fillvalue = "")
            if cell.strip()
        )
        if number < HEADING_SEARCH_ROWS:
            headings = _pick_headings(headings, cells)


def chunk_rows(
    rows: Iterable[Sequence[str]],
    location: Location,
) -> Iterator[TextChunk]:
    """
    Group table rows into chunks with one text line per line of the table
    """
    line = location.line

    for batch in batch_lines(label_rows(rows)):
        text = "\n".join(batch)
        if text.strip():
            yield TextChunk(text = text, location = replace(location, line = line))
        if line is not None:
            line += text.count("\n") + 1


def _pick_headings(headings: list[str], cells: Sequence[str]) -> list[str]:
    """
    Take the names in a row as headings if there are more of them than so far

    A row with a value below a heading is data. Only cells that read like a
    name are taken, because a file without headings starts with data, which
    must not be repeated on every row
    """
    words = [" ".join(cell.split()) for cell in cells]
    names = [word if HEADING.fullmatch(word) else "" for word in words]
    is_data = any(
        heading and word and not name
        for heading, word, name in zip(headings, words, names, strict = False)
    )
    if is_data or sum(map(bool, names)) <= sum(map(bool, headings)):
        return headings
    return names
