"""
©AngelaMos | 2026
pdf.py

Reads PDF files page by page with PyMuPDF

Each page is a chunk of its own, so a finding names the page and not a
line. MuPDF raises no error for a damaged page and has no limit for a
large one. So the characters of a page are counted before it is built,
and the warnings of MuPDF are read after it. The metadata, sticky notes,
and attached files of a PDF are not read.

Key exports:
  PDFExtractor - extractor for .pdf
  PAGE_MAX_CHARS - a page that shows more is not read, but reported

Connects to:
  file_scanner.py - creates the extractor
  limits.py - ExpansionLimit, which the text of every page counts towards
  base.py, errors.py - Source and ExtractionError
"""

import re
from collections import Counter, defaultdict
from collections.abc import Iterator
from dataclasses import replace
from typing import Any, cast

from dlp_scanner.constants import MB_BYTES
from dlp_scanner.errors import ExtractionError
from dlp_scanner.extractors.base import Source
from dlp_scanner.limits import ExpansionLimit
from dlp_scanner.models import TextChunk


PDF_EXTENSIONS: frozenset[str] = frozenset({".pdf"})

PAGE_MAX_CHARS: int = 1_000_000
SHOWN_TEXT = re.compile(rb"\((?:[^()\\]++|\\.)*+\)?|<[0-9A-Fa-f\s]++>", re.DOTALL)
DRAWN_FORM = re.compile(rb"/([^\s/()<>\[\]{}%]++)\s++Do\b")
ESCAPED_BYTE = re.compile(rb"#([0-9A-Fa-f]{2})")


class PDFExtractor:
    """
    Extracts text from PDF files using PyMuPDF
    """
    @property
    def supported_extensions(self) -> frozenset[str]:
        """
        File extensions this extractor handles
        """
        return PDF_EXTENSIONS

    def extract(self, source: Source) -> Iterator[TextChunk]:
        """
        Extract text from each page of a PDF

        MuPDF reads a damaged page as an empty one and only leaves a
        warning, which it would otherwise print to stdout. Reading the
        warnings clears them, so it is done once for every page. No page is
        then blamed for the damage of the one before
        """
        import pymupdf

        pymupdf.TOOLS.mupdf_display_errors(False)
        unread: defaultdict[str, list[str]] = defaultdict(list)

        with pymupdf.open(stream = source.file.read(), filetype = "pdf") as doc:
            if doc.needs_pass:
                raise ExtractionError("the PDF is protected with a password")

            pymupdf.TOOLS.mupdf_warnings()
            for page_num, page in enumerate(doc, 1):
                count = _count_characters(doc, page, source.expansion)
                text = page.get_text("text") if count <= PAGE_MAX_CHARS else ""
                warnings = pymupdf.TOOLS.mupdf_warnings()

                if count > PAGE_MAX_CHARS:
                    unread["too much text on page"].append(str(page_num))
                elif text.strip():
                    source.expansion.count_streamed(len(text))
                    yield TextChunk(
                        text = text,
                        location = replace(source.location,
                                           page = page_num),
                    )
                elif warnings:
                    unread["damaged page"].append(str(page_num))

        if unread:
            reasons = (f"{why} {', '.join(pages)}" for why, pages in unread.items())
            raise ExtractionError("; ".join(reasons))


def _count_characters(doc: Any, page: Any, expansion: ExpansionLimit) -> int:
    """
    Count the characters that a page shows, without building the page

    MuPDF needs about a hundred bytes of memory for each of them. A page can
    show far more than its file holds, since it can draw a form many times,
    and the form can draw others
    """
    forms = _list_forms(page)
    counts: dict[int, int] = {}

    def count(xref: int, user: int) -> int:
        """
        Count what a page or a form shows, with the forms that it draws
        """
        if xref not in counts:
            counts[xref] = 0
            content = _read_stream(doc, xref, expansion)
            draws = Counter(map(_decode_name, DRAWN_FORM.findall(content)))
            counts[xref] = sum(
                text.end() - text.start() for text in SHOWN_TEXT.finditer(content)
            ) + sum(
                draws[name] * count(form,
                                    form)
                for form, name, used_by in forms
                if used_by == user
            )
        return counts[xref]

    return sum(count(xref, 0) for xref in page.get_contents())


def _list_forms(page: Any) -> list[tuple[int, bytes, int]]:
    """
    List the forms of a page, their names, and the form that uses each

    If the list is damaged, the page can still have text of its own
    """
    try:
        return [
            (form,
             name.encode(errors = "surrogateescape"),
             used_by) for form, name, used_by, _ in page.get_xobjects()
        ]
    except Exception:
        return []


def _decode_name(name: bytes) -> bytes:
    """
    Decode a name in a PDF, where "#20" stands for a space
    """
    return ESCAPED_BYTE.sub(lambda code: bytes.fromhex(code[1].decode()), name)


def _read_stream(doc: Any, xref: int, expansion: ExpansionLimit) -> bytes:
    """
    Read what a page or a form draws, after measuring it

    A reference can also lead nowhere, and then nothing is drawn
    """
    from pymupdf import mupdf

    if not doc.xref_is_stream(xref):
        return b""

    stream = mupdf.pdf_open_stream_number(mupdf.PdfDocument(doc.this), xref)
    size = 0
    while skipped := mupdf.fz_skip(stream, MB_BYTES):
        size += skipped
        expansion.check(size)
    return cast(bytes, doc.xref_stream(xref))
