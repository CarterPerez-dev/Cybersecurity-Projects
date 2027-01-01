"""
©AngelaMos | 2026
office.py

Reads Word documents and Excel workbooks

Word stores headers, comments, and notes apart from the main text, so
every part of a WordprocessingML type is parsed as XML. An embedded .docx
file or printer settings have such a type but are not XML, and make the
whole document fail. Charts and most other embedded files are skipped.
Sheets are read row by row, then the comments and text boxes of an .xlsx
file. Of an .xls file only the cells are read. The libraries unpack .docx
and .xlsx without a limit, so _count_parts() adds up the sizes first.

Key exports:
  DocxExtractor, XlsxExtractor, XlsExtractor - one for each format

Connects to:
  file_scanner.py - creates the extractors
  tables.py - puts the column heading in front of every cell
  values.py - chunk_values() for comments and text boxes
  limits.py - ExpansionLimit, which counts the parts and the cells
"""

import re
import sys
import zipfile
import zlib
from collections.abc import Iterable, Iterator
from contextlib import closing, suppress
from dataclasses import replace
from typing import IO, Any

from dlp_scanner.errors import ExtractionError
from dlp_scanner.extractors.base import Source
from dlp_scanner.extractors.tables import chunk_rows, label_rows
from dlp_scanner.extractors.values import chunk_values
from dlp_scanner.limits import ExpansionLimit
from dlp_scanner.models import TextChunk


DOCX_EXTENSIONS: frozenset[str] = frozenset({".docx"})
XLSX_EXTENSIONS: frozenset[str] = frozenset({".xlsx"})
XLS_EXTENSIONS: frozenset[str] = frozenset({".xls"})
OFFICE_EXTENSIONS: frozenset[str] = (DOCX_EXTENSIONS | XLSX_EXTENSIONS | XLS_EXTENSIONS)

SHEET_FOLDER: str = "xl/worksheets/"
SHEET_MAX_ROWS: int = 1_048_576
SHEET_MAX_COLUMNS: int = 16_384
CELL_MAX_TAGS: int = 8
SHEET_BLOCK_BYTES: int = 256 * 1024
ROW_TAG = re.compile(rb"<(?P<closing>/?)(?:[\w.-]+:)?row(?:[\s/][^<>]*)?>")
DAMAGED_PART: tuple[type[Exception],
                    ...] = (
                        EOFError,
                        zipfile.BadZipFile,
                        zlib.error,
                    )
NOTE_PARTS: tuple[str, ...] = ("xl/comments", "xl/drawings/")
NOTE_TAGS: frozenset[str] = frozenset(
    {
        "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}comment",
        "{http://schemas.openxmlformats.org/drawingml/2006/main}p",
    }
)

WORD_CONTENT_TYPE: str = (
    "application/vnd.openxmlformats-officedocument.wordprocessingml."
)
WORD: str = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
FALLBACK: str = "{http://schemas.openxmlformats.org/markup-compatibility/2006}Fallback"

PARAGRAPH: str = f"{WORD}p"
TEXT_BOX: str = f"{WORD}txbxContent"
TABLE: str = f"{WORD}tbl"
ROW: str = f"{WORD}tr"
CELL: str = f"{WORD}tc"
CELL_SPAN: str = f"{WORD}tcPr/{WORD}gridSpan"
MAX_TABLE_COLUMNS: int = 63
TEXT_TAGS: frozenset[str] = frozenset({f"{WORD}t", f"{WORD}delText"})
CHARACTER_TAGS: dict[str,
                     str] = {
                         PARAGRAPH: " ",
                         f"{WORD}br": " ",
                         f"{WORD}cr": " ",
                         f"{WORD}tab": " ",
                         f"{WORD}ptab": " ",
                         f"{WORD}noBreakHyphen": "-",
                     }


class DocxExtractor:
    """
    Extracts text from DOCX files
    """
    @property
    def supported_extensions(self) -> frozenset[str]:
        """
        File extensions this extractor handles
        """
        return DOCX_EXTENSIONS

    def extract(self, source: Source) -> Iterator[TextChunk]:
        """
        Extract text from the Word parts of a document, and its author and title

        Headers, footers, comments and notes are parts of their own, beside
        the one with the main text
        """
        from docx import Document
        from docx.opc.part import XmlPart
        from docx.oxml.parser import parse_xml

        _count_parts(source)
        doc = Document(source.file)
        lines: list[str] = []

        for part in doc.part.package.iter_parts():
            if part.content_type.startswith(WORD_CONTENT_TYPE):
                parsed = isinstance(part, XmlPart)
                root = part.element if parsed else parse_xml(part.blob)
                _separate_text_boxes(root)
                lines.extend(_read_blocks(root))

        if doc.core_properties.author:
            lines.append(f"Author: {doc.core_properties.author}")
        if doc.core_properties.title:
            lines.append(f"Title: {doc.core_properties.title}")

        text = "\n".join(line for line in lines if line.strip())
        if text:
            yield TextChunk(text = text, location = source.location)


class XlsxExtractor:
    """
    Extracts text from XLSX files using openpyxl
    """
    @property
    def supported_extensions(self) -> frozenset[str]:
        """
        File extensions this extractor handles
        """
        return XLSX_EXTENSIONS

    def extract(self, source: Source) -> Iterator[TextChunk]:
        """
        Extract text from all sheets and cells

        A sheet states its own size, and rows outside of it would be left
        out. Some programs write a size that is too small
        """
        from openpyxl import load_workbook

        _count_parts(source, streamed = SHEET_FOLDER)
        with closing(load_workbook(
                source.file,
                read_only = True,
                data_only = True,
        )) as wb:
            for sheet in wb.worksheets:
                sheet.reset_dimensions()
                rows = sheet.iter_rows(values_only = True)
                yield from chunk_rows(
                    _write_cells(rows,
                                 source.expansion),
                    replace(source.location,
                            sheet_name = sheet.title),
                )

        yield from chunk_values(_read_notes(source), source.location)


class XlsExtractor:
    """
    Extracts text from legacy XLS files using xlrd
    """
    @property
    def supported_extensions(self) -> frozenset[str]:
        """
        File extensions this extractor handles
        """
        return XLS_EXTENSIONS

    def extract(self, source: Source) -> Iterator[TextChunk]:
        """
        Extract text from legacy Excel workbooks

        The library reports odd files on stdout unless told otherwise, which
        would end up in the middle of a JSON report
        """
        import xlrd

        wb = xlrd.open_workbook(
            file_contents = source.file.read(),
            logfile = sys.stderr,
        )
        for sheet in wb.sheets():
            rows = map(sheet.row_values, range(sheet.nrows))
            yield from chunk_rows(
                _write_cells(rows,
                             source.expansion),
                replace(source.location,
                        sheet_name = sheet.name),
            )


def _count_parts(source: Source, streamed: str | None = None) -> None:
    """
    Stop an Office file that expands to far more than its size

    It is a ZIP archive, and the libraries hold its parts in memory, except
    for the sheets of a workbook, of which they hold one row at a time
    """
    with zipfile.ZipFile(source.file) as package:
        for part in package.infolist():
            if streamed is None or not part.filename.startswith(streamed):
                source.expansion.count(part.file_size)
                continue

            source.expansion.count_streamed(part.file_size)
            with package.open(part) as sheet, suppress(*DAMAGED_PART):
                _check_row_width(sheet)


def _check_row_width(sheet: IO[bytes]) -> None:
    """
    Stop a sheet with a row that has more cells than Excel allows

    openpyxl loads all of them, and can need more than a kilobyte for each. A
    block is only searched up to its last tag, which can go on in the next one
    """
    in_row = False
    tags = 0
    rest = b""

    while data := sheet.read(SHEET_BLOCK_BYTES):
        block = rest + data
        last_tag = block.rfind(b"<")
        block, rest = block[: last_tag], block[last_tag :]

        position = 0
        for row in ROW_TAG.finditer(block):
            in_row = not (row["closing"] or row[0].endswith(b"/>"))
            tags = 0
            position = row.end()

        if in_row:
            tags += block.count(b"<", position)
        if tags > SHEET_MAX_COLUMNS * CELL_MAX_TAGS:
            raise ExtractionError("a sheet has more columns than Excel allows")


def _write_cells(
    rows: Iterable[Iterable[Any]],
    expansion: ExpansionLimit,
) -> Iterator[list[str]]:
    """
    Write the cells of a sheet as text

    Any number of cells can refer to the same text. A row can also have any
    number, and openpyxl makes up all the rows that are missing before it
    """
    for number, row in enumerate(rows, 1):
        if number > SHEET_MAX_ROWS:
            raise ExtractionError("a sheet has more rows than Excel allows")
        cells = ["" if cell is None else str(cell) for cell in row]
        expansion.count_streamed(sum(map(len, cells)))
        yield cells


def _read_notes(source: Source) -> Iterator[str]:
    """
    Read the comments and text boxes of a workbook

    They are stored beside the sheets, and openpyxl leaves them out when it
    reads a workbook row by row
    """
    from defusedxml.ElementTree import fromstring

    with zipfile.ZipFile(source.file) as package:
        for name in package.namelist():
            if name.startswith(NOTE_PARTS) and name.endswith(".xml"):
                for element in fromstring(package.read(name)).iter():
                    if element.tag in NOTE_TAGS:
                        yield "".join(element.itertext())


def _separate_text_boxes(root: Any) -> None:
    """
    Move text boxes behind the text of the paragraphs they are attached to

    Each of them is stored twice, and the copy for old versions of Word is
    removed
    """
    for copy in list(root.iter(FALLBACK)):
        copy.getparent().remove(copy)
    for box in list(root.iter(TEXT_BOX)):
        root.append(box)


def _read_blocks(element: Any) -> Iterator[str]:
    """
    Read the paragraphs and tables below an element in document order
    """
    for child in element:
        if child.tag == PARAGRAPH:
            yield _read_text(child)
        elif child.tag == TABLE:
            yield from label_rows(map(_read_row, _own(child, ROW, TABLE)))
        else:
            yield from _read_blocks(child)


def _own(element: Any, tag: str, container: str) -> Iterator[Any]:
    """
    Find the rows of a table or the cells of a row, but not of nested tables
    """
    for part in element.iter(tag):
        if next(part.iterancestors(container)) is element:
            yield part


def _read_row(row: Any) -> list[str]:
    """
    Read the cells of a table row, one for every column a merged cell covers
    """
    cells: list[str] = []
    for cell in _own(row, CELL, ROW):
        span = cell.find(CELL_SPAN)
        columns = 1 if span is None else int(span.get(f"{WORD}val"))
        cells.append(_read_text(cell))
        cells.extend([""] * (min(columns, MAX_TABLE_COLUMNS) - 1))
    return cells


def _read_text(element: Any) -> str:
    """
    Join the text below an element, including tracked deletions
    """
    pieces = [
        (node.text or "")
        if node.tag in TEXT_TAGS else CHARACTER_TAGS.get(node.tag,
                                                         "") for node in element.iter()
    ]
    return "".join(pieces).strip()
