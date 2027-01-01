"""
©AngelaMos | 2026
test_office.py

Tests for scanning Word and Excel files

PLACES puts an SSN into many parts of a Word document, such as a footnote
or a tracked deletion, and each has to be found once. Sheets that Excel
would not write are built from XML. .xls is tested in test_file_coverage.py.

Tests:
  DocxExtractor - the places, merged cells, and files that are too large
  XlsxExtractor - comments, text boxes, sheet sizes, and damage

Connects to:
  file_scanner.py - FileScanner
  documents.py - docx_file(), xlsx_file(), and zip_file()
  limits.py, office.py - one test each lowers a limit there
"""

import io
import random
import re
import zipfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

import docx
import openpyxl
import pytest
from docx.opc.constants import CONTENT_TYPE, RELATIONSHIP_TYPE
from docx.opc.packuri import PackURI
from docx.opc.part import Part
from docx.oxml import parse_xml
from openpyxl.comments import Comment

from dlp_scanner import limits
from dlp_scanner.config import ScanConfig
from dlp_scanner.detectors.registry import DetectorRegistry
from dlp_scanner.extractors import office
from dlp_scanner.models import ScanResult
from dlp_scanner.scanners.file_scanner import FileScanner
from tests.documents import docx_file, xlsx_file, zip_file


SSN = "456-78-9012"
SHEET = "xl/worksheets/sheet1.xml"
SPREADSHEET = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
STRINGS_TYPE = (
    b'<Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.'
    b'openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/></Types>'
)
NAMESPACES = " ".join(
    f'xmlns:{prefix}="{uri}"' for prefix, uri in {
        "w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main",
        "mc": "http://schemas.openxmlformats.org/markup-compatibility/2006",
        "wps": "http://schemas.microsoft.com/office/word/2010/wordprocessingShape",
        "v": "urn:schemas-microsoft-com:vml",}.items()
)
PARAGRAPH = f"<w:p><w:r><w:t>Employee SSN: {SSN}</w:t></w:r></w:p>"
MODERN_BOX = (f"<wps:txbx><w:txbxContent>{PARAGRAPH}</w:txbxContent></wps:txbx>")
OLD_BOX = (
    f"<w:pict><v:textbox><w:txbxContent>{PARAGRAPH}</w:txbxContent></v:textbox></w:pict>"
)


def _scan(path: Path) -> ScanResult:
    """
    Scan a file with the default configuration
    """
    return FileScanner(ScanConfig(), DetectorRegistry()).scan(str(path))


def _parts(content: bytes) -> dict[str, bytes]:
    """
    Read the parts of an Office file
    """
    with zipfile.ZipFile(io.BytesIO(content)) as package:
        return {name: package.read(name) for name in package.namelist()}


def _workbook(rows: str, prefix: str = "", shared_text: str = "") -> bytes:
    """
    Build a workbook from the XML of its rows, and a text for cells to share
    """
    attribute = f"xmlns:{prefix.rstrip(':')}" if prefix else "xmlns"
    sheet = (
        f'<{prefix}worksheet {attribute}="{SPREADSHEET}"><{prefix}sheetData>{rows}'
        f"</{prefix}sheetData></{prefix}worksheet>"
    )
    strings = f'<sst xmlns="{SPREADSHEET}"><si><t>{shared_text}</t></si></sst>'

    parts = _parts(xlsx_file([["x"]]))
    parts[SHEET] = sheet.encode()
    parts["xl/sharedStrings.xml"] = strings.encode()
    types = parts["[Content_Types].xml"]
    parts["[Content_Types].xml"] = types.replace(b"</Types>", STRINGS_TYPE)
    return zip_file(parts)


def _xml(content: str) -> Any:
    """
    Parse a piece of WordprocessingML that starts with its outermost tag
    """
    tag = content.index(" ") if " " in content.partition(">")[0] else content.index(">")
    return parse_xml(f"{content[: tag]} {NAMESPACES}{content[tag :]}")


def _add_to_body(document: Any, content: str) -> None:
    """
    Put a block at the start of the text of a document
    """
    document.element.body.insert(0, _xml(content))


def _add_to_paragraph(document: Any, content: str) -> None:
    """
    Append a run to a new paragraph
    """
    document.add_paragraph("before ")._p.append(_xml(content))


def _add_notes(document: Any, kind: str) -> None:
    """
    Add a part with footnotes or endnotes to a document
    """
    content = _xml(f"<w:{kind}s><w:{kind}>{PARAGRAPH}</w:{kind}></w:{kind}s>")
    part = Part(
        PackURI(f"/word/{kind}s.xml"),
        getattr(CONTENT_TYPE,
                f"WML_{kind.upper()}S"),
        docx.oxml.xmlchemy.serialize_for_reading(content).encode(),
        document.part.package,
    )
    document.part.relate_to(part, getattr(RELATIONSHIP_TYPE, f"{kind.upper()}S"))


def _add_header(document: Any) -> None:
    """
    Write to the page header
    """
    document.sections[0].header.paragraphs[0].text = f"Employee SSN: {SSN}"


def _add_first_page_footer(document: Any) -> None:
    """
    Write to the footer that only the first page has
    """
    document.sections[0].different_first_page_header_footer = True
    footer = document.sections[0].first_page_footer
    footer.paragraphs[0].text = f"Employee SSN: {SSN}"


def _add_header_table(document: Any) -> None:
    """
    Put a table into the page header
    """
    table = document.sections[0].header.add_table(1, 2, docx.shared.Inches(6))
    table.cell(0, 0).text, table.cell(0, 1).text = "SSN", SSN


def _add_comment(document: Any) -> None:
    """
    Comment on a paragraph
    """
    runs = document.add_paragraph("body").runs
    document.add_comment(runs, text = f"Employee SSN: {SSN}", author = "HR")


def _add_nested_table(document: Any) -> None:
    """
    Put a table into a cell of another one
    """
    cell = document.add_table(1, 1).cell(0, 0)
    cell.text = "outer"
    cell.add_table(1, 1).cell(0, 0).text = f"Employee SSN: {SSN}"


PLACES: dict[
    str,
    Callable[[Any],
             None]] = {
                 "header":
                 _add_header,
                 "first page footer":
                 _add_first_page_footer,
                 "table in the header":
                 _add_header_table,
                 "comment":
                 _add_comment,
                 "nested table":
                 _add_nested_table,
                 "footnote":
                 lambda d: _add_notes(d, "footnote"),
                 "endnote":
                 lambda d: _add_notes(d, "endnote"),
                 "content control":
                 lambda d: _add_to_body(
                     d,
                     f"<w:sdt><w:sdtContent>{PARAGRAPH}</w:sdtContent></w:sdt>",),
                 "table row in a content control":
                 lambda d: _add_to_body(
                     d,
                     "<w:tbl><w:sdt><w:sdtContent><w:tr><w:tc>"
                     f"{PARAGRAPH}</w:tc></w:tr></w:sdtContent></w:sdt></w:tbl>",),
                 "text box":
                 lambda d: _add_to_paragraph(
                     d,
                     "<w:r><mc:AlternateContent><mc:Choice Requires='wps'>"
                     f"{MODERN_BOX}</mc:Choice><mc:Fallback>{OLD_BOX}"
                     "</mc:Fallback></mc:AlternateContent></w:r>",),
                 "text box of an old version":
                 lambda d: _add_to_paragraph(
                     d,
                     f"<w:r>{OLD_BOX}</w:r>",),
                 "tracked deletion":
                 lambda d: _add_to_paragraph(
                     d,
                     f"<w:del><w:r><w:delText>SSN {SSN}</w:delText></w:r></w:del>",),
                 "hyperlink":
                 lambda d: _add_to_paragraph(
                     d,
                     f"<w:hyperlink><w:r><w:t>{SSN}</w:t></w:r></w:hyperlink>",),
                 "hyphens that do not break":
                 lambda d: _add_to_paragraph(
                     d,
                     "<w:r><w:tab/><w:t>456</w:t><w:noBreakHyphen/><w:t>78</w:t>"
                     "<w:noBreakHyphen/><w:t>9012</w:t></w:r>",),
                 "lines of one paragraph":
                 lambda d: _add_to_paragraph(
                     d,
                     f"<w:r><w:br/><w:t>{SSN}</w:t><w:cr/><w:t>9</w:t></w:r>",),
             }


class TestWord:
    @pytest.mark.parametrize("place", PLACES)
    def test_text_is_read_once_wherever_it_is(self, tmp_path: Path, place: str) -> None:
        document = docx.Document()
        PLACES[place](document)
        document.save(str(tmp_path / "a.docx"))
        result = _scan(tmp_path)
        assert [finding.rule_id for finding in result.findings] == ["PII_SSN"]
        assert result.errors == []

    def test_merged_cells_keep_the_columns_in_line(self, tmp_path: Path) -> None:
        document = docx.Document()
        table = document.add_table(rows = 2, cols = 4)
        for cell, text in zip(
                table.rows[0].cells,
                ("name", "city", "ssn", "order"),
                strict = True,
        ):
            cell.text = text
        cells = table.rows[1].cells
        cells[0].merge(cells[1]).text = "Ann, Berlin"
        cells[2].text, cells[3].text = "456789012", "7"
        document.save(str(tmp_path / "a.docx"))
        result = _scan(tmp_path)
        assert len(result.findings) == 1
        assert "ssn: *****9012" in result.findings[0].redacted_snippet

    def test_value_in_a_merged_cell_is_reported_once(self, tmp_path: Path) -> None:
        document = docx.Document()
        cells = document.add_table(rows = 1, cols = 3).rows[0].cells
        cells[0].merge(cells[2]).text = f"SSN {SSN}"
        document.save(str(tmp_path / "a.docx"))
        assert len(_scan(tmp_path).findings) == 1


class TestExcel:
    @pytest.mark.parametrize("dimension", ["A1", "A1:B1", "ZZ9:ZZ9", ""])
    def test_size_that_a_sheet_claims_to_have_does_not_matter(
        self,
        tmp_path: Path,
        dimension: str,
    ) -> None:
        rows = [["name", "ssn"], *([f"P{i}", f"456-78-{1000 + i}"] for i in range(50))]
        path = tmp_path / "book.xlsx"
        parts = {
            name:
            re.sub(
                rb'<dimension ref="[^"]*"\s*/>',
                f'<dimension ref="{dimension}"/>'.encode() if dimension else b"",
                content,
            )
            for name, content in _parts(xlsx_file(rows)).items()
        }
        path.write_bytes(zip_file(parts))
        result = _scan(path)
        assert len(result.findings) == 50
        assert result.errors == []


class TestNotesInWorkbooks:
    def test_comment_on_a_cell(self, tmp_path: Path) -> None:
        book = openpyxl.Workbook()
        assert book.active is not None
        book.active["A1"] = "name"
        book.active["A1"].comment = Comment(f"Employee SSN: {SSN}", "Ann")
        book.save(tmp_path / "book.xlsx")
        result = _scan(tmp_path)
        assert len(result.findings) == 1
        assert result.errors == []

    @pytest.mark.parametrize(
        ("name",
         "content"),
        [
            (
                "xl/comments1.xml",
                '<comments xmlns="http://schemas.openxmlformats.org/spreadsheetml/'
                '2006/main"><commentList><comment ref="A1"><text><r><t>SSN: 456-</t>'
                "</r><r><t>78-9012</t></r></text></comment></commentList></comments>",
            ),
            (
                "xl/drawings/drawing1.xml",
                '<d xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
                "<a:p><a:r><a:t>SSN: 456-</a:t></a:r><a:r><a:t>78-9012</a:t></a:r>"
                "</a:p><a:p><a:r><a:t>second line</a:t></a:r></a:p></d>",
            ),
        ],
        ids = ["comment",
               "text box"],
    )
    def test_text_that_changes_its_format_halfway(
        self,
        tmp_path: Path,
        name: str,
        content: str,
    ) -> None:
        parts = _parts(xlsx_file([["name"]])) | {name: content.encode()}
        (tmp_path / "book.xlsx").write_bytes(zip_file(parts))
        assert len(_scan(tmp_path).findings) == 1

    def test_damaged_comments_do_not_hide_the_cells(self, tmp_path: Path) -> None:
        parts = _parts(xlsx_file([["ssn", SSN]])) | {"xl/comments1.xml": b"<a"}
        path = tmp_path / "book.xlsx"
        path.write_bytes(zip_file(parts))
        result = _scan(path)
        assert len(result.findings) == 1
        assert result.errors == [f"Not fully scanned: {path} (ParseError)"]


class TestExpansion:
    @pytest.mark.parametrize("folder", ["", "archive.zip!"])
    @pytest.mark.parametrize(
        ("name",
         "content",
         "part"),
        [
            ("a.docx",
             docx_file("text"),
             "word/document.xml"),
            ("a.docx",
             docx_file("text"),
             "word/unused.xml"),
            ("a.xlsx",
             xlsx_file([["ssn",
                         SSN]]),
             "xl/sharedStrings.xml"),
            ("a.xlsx",
             xlsx_file([["ssn",
                         SSN]]),
             SHEET),
        ],
    )
    def test_small_file_that_would_fill_the_memory_is_not_read(
        self,
        tmp_path: Path,
        folder: str,
        name: str,
        content: bytes,
        part: str,
    ) -> None:
        bomb = zip_file(_parts(content) | {part: b"<a>b</a>" * 1_000_000})
        path = tmp_path / (folder.rstrip("!") or name)
        path.write_bytes(zip_file({name: bomb}) if folder else bomb)
        limit = max(1, 100 * path.stat().st_size // 2**20)
        assert limit < 8
        result = _scan(path)
        assert result.findings == []
        assert result.targets_scanned == 0
        assert f"expands past its limit of {limit} MB" in result.errors[0]

    def test_sheet_may_be_larger_than_what_is_loaded_as_a_whole(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(limits, "MAX_TOTAL_BYTES", 2**19)
        rows = [["name", "ssn"], *([f"P{i}", i] for i in range(9000)), ["Ann", SSN]]
        content = xlsx_file(rows)
        assert len(_parts(content)[SHEET]) > 2**19
        (tmp_path / "a.xlsx").write_bytes(content)
        result = _scan(tmp_path)
        assert len(result.findings) == 1
        assert result.errors == []

    def test_text_that_many_cells_share_counts_every_time(self, tmp_path: Path) -> None:
        first = f'<row><c t="str"><v>SSN {SSN}</v></c></row>'
        others = '<row><c t="s"><v>0</v></c></row>' * 50
        path = tmp_path / "a.xlsx"
        path.write_bytes(_workbook(first + others, shared_text = "x" * 50_000))
        result = _scan(path)
        assert len(result.findings) == 1
        assert result.errors == [
            f"Not fully scanned: {path} (expands past its limit of 1 MB)"
        ]


class TestSheetsBeyondTheLimitsOfExcel:
    @pytest.mark.parametrize("prefix", ["", "x:"])
    def test_row_with_too_many_cells_is_not_loaded(
        self,
        tmp_path: Path,
        prefix: str,
    ) -> None:
        cells = f"<{prefix}c><{prefix}v>1</{prefix}v></{prefix}c>" * 40_000
        rows = f"<{prefix}row/><{prefix}row>{cells}</{prefix}row>"
        path = tmp_path / "a.xlsx"
        path.write_bytes(_workbook(rows, prefix))
        assert _scan(path).errors == [
            f"Not fully scanned: {path} (a sheet has more columns than Excel allows)"
        ]

    @pytest.mark.parametrize("prefix", ["", "x:"])
    def test_many_rows_and_widest_row_are_read(
        self,
        tmp_path: Path,
        prefix: str,
    ) -> None:
        cell = f"<{prefix}c><{prefix}v>1</{prefix}v></{prefix}c>"
        text = f'<{prefix}c t="str"><{prefix}v>SSN {SSN}</{prefix}v></{prefix}c>'
        narrow = f"<{prefix}row>{cell * 9}</{prefix}row>" * 1000
        widest = f"<{prefix}row>{cell * 16_383}{text}</{prefix}row>"
        path = tmp_path / "a.xlsx"
        path.write_bytes(_workbook(narrow + widest + narrow, prefix))
        result = _scan(path)
        assert len(result.findings) == 1
        assert result.errors == []

    def test_missing_rows_are_not_made_up_without_end(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(office, "SHEET_MAX_ROWS", 1000)
        text = f'<c t="str"><v>SSN {SSN}</v></c>'
        rows = f'<row>{text}</row><row r="99999999999"><c><v>1</v></c></row>'
        path = tmp_path / "a.xlsx"
        path.write_bytes(_workbook(rows))
        result = _scan(path)
        assert len(result.findings) == 1
        assert result.errors == [
            f"Not fully scanned: {path} (a sheet has more rows than Excel allows)"
        ]

    def test_damaged_sheet_is_read_up_to_the_damage(self, tmp_path: Path) -> None:
        rng = random.Random(1)
        rows = [[f"SSN 456-78-{i}", rng.random()] for i in range(1000, 4000)]
        content = bytearray(xlsx_file(rows))
        with zipfile.ZipFile(io.BytesIO(content)) as package:
            sheet = package.getinfo(SHEET)
        middle = sheet.header_offset + sheet.compress_size // 2
        content[middle : middle + 100] = bytes(100)
        path = tmp_path / "a.xlsx"
        path.write_bytes(content)
        result = _scan(path)
        assert 1000 < len(result.findings) < 2000
        assert str(path) in result.errors[0]
