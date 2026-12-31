"""
©AngelaMos | 2026
test_pdf.py

Tests for scanning PDF files

The PDFs are built with PyMuPDF and then changed object by object, to get
pages that show too much text, draw a form over and over, or point to
content that is missing. A page with too much text must not even be built,
so one test watches Page.get_text().

Tests:
  PDFExtractor - size limits, forms, and damaged pages

Connects to:
  file_scanner.py - FileScanner
  pdf.py - PAGE_MAX_CHARS
"""

import random
from pathlib import Path
from typing import Any

import pymupdf
import pytest

from dlp_scanner.config import ScanConfig
from dlp_scanner.detectors.registry import DetectorRegistry
from dlp_scanner.extractors.pdf import PAGE_MAX_CHARS
from dlp_scanner.models import ScanResult
from dlp_scanner.scanners.file_scanner import FileScanner


SSN = "456-78-9012"
LINE = b"BT /helv 1 Tf 10 700 Td (" + b"a" * 1000 + b") Tj ET\n"


def _document(pages: int) -> Any:
    """
    Build a PDF with an SSN on every page
    """
    document = pymupdf.open()
    for _ in range(pages):
        document.new_page().insert_text((72, 72), f"SSN: {SSN}")
    return document


def _set_content(document: Any, number: int, content: bytes) -> None:
    """
    Replace what a page draws
    """
    document.update_stream(document[number].get_contents()[0], content)


def _add_form(document: Any, content: bytes, uses: int | None = None) -> int:
    """
    Add a form that draws something, and may draw another form named Fm#201
    """
    fonts = document.xref_get_key(document[0].xref, "Resources/Font")[1]
    others = f"/XObject<</Fm#201 {uses} 0 R>>" if uses else ""
    form = document.get_new_xref()
    document.update_object(
        form,
        "<</Type/XObject/Subtype/Form/BBox[0 0 612 792]"
        f"/Resources<</Font{fonts}{others}>>>>",
    )
    document.update_stream(form, content)
    return int(form)


def _use_form(document: Any, number: int, form: int, name: str = "Fm0") -> None:
    """
    Let a page draw a form once
    """
    fonts = document.xref_get_key(document[number].xref, "Resources/Font")[1]
    resources = f"<</Font{fonts}/XObject<</{name} {form} 0 R>>>>"
    document.xref_set_key(document[number].xref, "Resources", resources)
    _set_content(document, number, f"/{name} Do".encode())


def _scan(path: Path, document: Any) -> ScanResult:
    """
    Save a PDF and scan it with the default configuration
    """
    document.save(str(path), deflate = True)
    return FileScanner(ScanConfig(), DetectorRegistry()).scan(str(path))


def _pages(result: ScanResult) -> list[int | None]:
    """
    List the pages that hold an SSN
    """
    return [finding.location.page for finding in result.findings]


def _fill_page(document: Any) -> None:
    """
    Write too much text on a page, in a file of a size that allows it
    """
    document.embfile_add("noise", random.Random(1).randbytes(50_000))
    _set_content(document, 1, LINE * (PAGE_MAX_CHARS // 1000 + 1))


def _repeat_content(document: Any) -> None:
    """
    Let a page draw the same content many times
    """
    _set_content(document, 1, LINE * 100)
    content = document[1].get_contents()[0]
    references = f"{content} 0 R " * (PAGE_MAX_CHARS // 100_000 + 1)
    document.xref_set_key(document[1].xref, "Contents", f"[{references}]")


def _nest_forms(document: Any) -> None:
    """
    Let a page draw a form that draws others, down to a small one with text
    """
    form = _add_form(document, LINE * 10)
    for _ in range(3):
        form = _add_form(document, b"/Fm#201 Do " * 10, uses = form)
    _use_form(document, 1, form)


def _use_form_with_itself(document: Any) -> None:
    """
    Let a page draw a form that draws itself
    """
    form = _add_form(document, LINE + b"/Fm#201 Do", uses = 1)
    key = "Resources/XObject"
    document.xref_set_key(form, key, f"<</Fm#201 {form} 0 R>>")
    _use_form(document, 1, form)


class TestPagesWithTooMuchText:
    @pytest.mark.parametrize("fill", [_fill_page, _repeat_content, _nest_forms])
    def test_page_is_not_built_and_the_others_are_read(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        fill: Any,
    ) -> None:
        built: list[int] = []
        get_text = pymupdf.Page.get_text

        def build(page: Any, *args: Any) -> Any:
            """
            Build the text of a page and note its number
            """
            built.append(page.number + 1)
            return get_text(page, *args)

        monkeypatch.setattr(pymupdf.Page, "get_text", build)
        document = _document(3)
        fill(document)
        path = tmp_path / "a.pdf"
        result = _scan(path, document)
        assert _pages(result) == built == [1, 3]
        assert result.errors == [f"Not fully scanned: {path} (too much text on page 2)"]

    def test_content_that_expands_too_far_is_not_loaded(self, tmp_path: Path) -> None:
        document = _document(1)
        _set_content(document, 0, LINE * 5000)
        path = tmp_path / "a.pdf"
        result = _scan(path, document)
        assert result.errors == [
            f"Not fully scanned: {path} (expands past its limit of 1 MB)"
        ]

    def test_text_that_many_pages_share_counts_every_time(self, tmp_path: Path) -> None:
        document = _document(20)
        _set_content(document, 1, LINE * 300)
        content = document[1].get_contents()[0]
        for number in range(2, 20):
            document.xref_set_key(document[number].xref, "Contents", f"{content} 0 R")
        path = tmp_path / "a.pdf"
        result = _scan(path, document)
        assert _pages(result) == [1]
        assert result.errors == [
            f"Not fully scanned: {path} (expands past its limit of 1 MB)"
        ]


class TestPagesOfOrdinarySize:
    def test_text_in_a_form_is_read(self, tmp_path: Path) -> None:
        document = _document(1)
        form = _add_form(document, f"BT /helv 9 Tf 9 700 Td (SSN {SSN}) Tj ET".encode())
        _use_form(document, 0, form)
        result = _scan(tmp_path / "a.pdf", document)
        assert _pages(result) == [1]
        assert result.errors == []

    def test_form_that_draws_itself(self, tmp_path: Path) -> None:
        document = _document(3)
        _use_form_with_itself(document)
        result = _scan(tmp_path / "a.pdf", document)
        assert _pages(result) == [1, 3]
        assert result.errors == []

    def test_form_with_a_name_that_is_not_text(self, tmp_path: Path) -> None:
        document = _document(2)
        form = _add_form(document, b"")
        _use_form(document, 1, form, name = "#C4")
        result = _scan(tmp_path / "a.pdf", document)
        assert _pages(result) == [1]
        assert result.errors == []

    def test_damaged_list_of_forms_does_not_hide_the_text(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        def fail(_: Any) -> None:
            raise ValueError("bad page number(s)")

        monkeypatch.setattr(pymupdf.Page, "get_xobjects", fail)
        result = _scan(tmp_path / "a.pdf", _document(1))
        assert _pages(result) == [1]
        assert result.errors == []


class TestDamagedPages:
    def test_reference_to_missing_content_does_not_hide_the_other_pages(
        self,
        tmp_path: Path,
    ) -> None:
        document = _document(2)
        document.xref_set_key(document[0].xref, "Contents", "[9999 0 R]")
        path = tmp_path / "a.pdf"
        result = _scan(path, document)
        assert _pages(result) == [2]
        assert result.errors == [f"Not fully scanned: {path} (damaged page 1)"]

    def test_blank_page_is_not_blamed_for_the_one_before(self, tmp_path: Path) -> None:
        document = _document(2)
        content = document.xref_stream(document[0].get_contents()[0])
        _set_content(document, 0, content + b" Q Q Q Q Q")
        _set_content(document, 1, b"")
        result = _scan(tmp_path / "a.pdf", document)
        assert _pages(result) == [1]
        assert result.errors == []
