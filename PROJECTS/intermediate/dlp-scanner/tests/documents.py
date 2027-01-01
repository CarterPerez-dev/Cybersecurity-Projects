"""
©AngelaMos | 2026
documents.py

Builds Office files, PDFs, archives, and mails for the tests

Each public function returns the bytes of one file, so a test can write it
to disk or put it into another one. An Outlook mail is put together from
OLE entries and MAPI properties, with every attachment in its own folder.

Key exports:
  docx_file(), xlsx_file(), pdf_file() - one document of each format
  zip_file(), tar_file() - archives of the files that are passed in
  mail_file(), outlook_file() - mails with attachments, as EML and MSG

Connects to:
  test_email.py, test_members.py, test_office.py - scan these files
  test_file_coverage.py - packs a log with zip_file()
"""

import io
import struct
import tarfile
import zipfile
from collections.abc import Mapping, Sequence
from email.message import EmailMessage
from typing import Any

import docx
import openpyxl
import pymupdf
from extract_msg.ole_writer import OleWriter


FLAGS_READABLE_WRITABLE = 6
MAPI_INTEGER = 0x0003
MAPI_OBJECT = 0x000D
MAPI_TEXT = 0x001F
MAPI_BYTES = 0x0102
ATTACH_DATA = 0x3701
ATTACH_METHOD = 0x3705
ATTACH_NAME = 0x3707
BY_VALUE, BY_REFERENCE, EMBEDDED_MAIL = 1, 2, 5
BODY_RTF, BODY_HTML = 0x1009, 0x1013

OutlookMail = tuple[str | None, Mapping[str, Any]]


def docx_file(*paragraphs: str) -> bytes:
    """
    Build a Word document
    """
    document = docx.Document()
    for text in paragraphs:
        document.add_paragraph(text)
    output = io.BytesIO()
    document.save(output)
    return output.getvalue()


def xlsx_file(rows: Sequence[Sequence[object]]) -> bytes:
    """
    Build an Excel workbook with one sheet
    """
    book = openpyxl.Workbook()
    assert book.active is not None
    for row in rows:
        book.active.append(row)
    output = io.BytesIO()
    book.save(output)
    return output.getvalue()


def pdf_file(*pages: str) -> bytes:
    """
    Build a PDF with one line of text per page
    """
    document = pymupdf.open()
    for text in pages:
        document.new_page().insert_text((72, 72), text)
    content: bytes = document.tobytes()
    return content


def zip_file(members: Mapping[str, bytes]) -> bytes:
    """
    Build a compressed ZIP archive
    """
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in members.items():
            archive.writestr(name, content)
    return output.getvalue()


def tar_file(members: Mapping[str, bytes]) -> bytes:
    """
    Build a TAR archive compressed with gzip
    """
    output = io.BytesIO()
    with tarfile.open(fileobj = output, mode = "w:gz") as archive:
        for name, content in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
    return output.getvalue()


def mail_file(body: str, attachments: Mapping[str, bytes] | None = None) -> bytes:
    """
    Build an EML mail with attached files
    """
    mail = EmailMessage()
    mail["From"], mail["To"], mail["Subject"] = "a@x.org", "b@x.org", "files"
    mail.set_content(body)
    for name, content in (attachments or {}).items():
        mail.add_attachment(
            content,
            maintype = "application",
            subtype = "octet-stream",
            filename = name,
        )
    return bytes(mail)


def outlook_file(
    body: str | None,
    attachments: Mapping[str,
                         Any] | None = None,
    formatted: Mapping[int,
                       bytes] | None = None,
) -> bytes:
    """
    Build an Outlook MSG mail

    An attachment is the content of a file, a mail given as its body and
    attachments, or None for a file that the mail only refers to. A formatted
    version of the body is stored under BODY_HTML or BODY_RTF
    """
    writer = OleWriter()
    _add_outlook_mail(writer, [], (body, attachments or {}), formatted or {})
    writer.addEntry("__nameid_version1.0", storage = True)
    for name in ("00020102", "00030102", "00040102"):
        writer.addEntry(["__nameid_version1.0", f"__substg1.0_{name}"], b"")
    output = io.BytesIO()
    writer.write(output)
    return output.getvalue()


def _add_outlook_mail(
    writer: OleWriter,
    folder: list[str],
    mail: OutlookMail,
    formatted: Mapping[int,
                       bytes],
) -> None:
    """
    Store a mail and its attachments below a folder of an OLE file
    """
    body, attachments = mail
    count = len(attachments)
    properties = bytes(8) + struct.pack("<IIII", 0, count, 0, count)
    if not folder:
        properties += bytes(8)

    for tag, text in (
        (0x001A, "IPM.Note"),
        (0x0037, "files"),
        (0x1000, body),
        (0x0C1A, "Alice"),
        (0x0C1F, "a@x.org"),
        (0x0E04, "b@x.org"),
    ):
        if text is not None:
            content = text.encode("utf-16-le")
            writer.addEntry([*folder, f"__substg1.0_{tag:04X}001F"], content)
            properties += _outlook_property(MAPI_TEXT, tag, len(content) + 2)
    for tag, content in formatted.items():
        writer.addEntry([*folder, f"__substg1.0_{tag:04X}0102"], content)
        properties += _outlook_property(MAPI_BYTES, tag, len(content))
    writer.addEntry([*folder, "__properties_version1.0"], properties)

    for number, (name, attached) in enumerate(attachments.items()):
        place = [*folder, f"__attach_version1.0_#{number:08X}"]
        writer.addEntry(place, storage = True)
        _add_outlook_attachment(writer, place, name, attached)


def _add_outlook_attachment(
    writer: OleWriter,
    place: list[str],
    name: str,
    attached: Any,
) -> None:
    """
    Store one attachment of an Outlook mail
    """
    label = name.encode("utf-16-le")
    for tag in (ATTACH_NAME, 0x3001):
        writer.addEntry([*place, f"__substg1.0_{tag:04X}001F"], label)
    properties = bytes(8) + _outlook_property(MAPI_TEXT, ATTACH_NAME, len(label) + 2)

    if attached is None:
        method = BY_REFERENCE
    elif isinstance(attached, bytes):
        method = BY_VALUE
        writer.addEntry([*place, "__substg1.0_37010102"], attached)
        properties += _outlook_property(MAPI_BYTES, ATTACH_DATA, len(attached))
    else:
        method = EMBEDDED_MAIL
        inner = [*place, "__substg1.0_3701000D"]
        writer.addEntry(inner, storage = True)
        properties += _outlook_property(MAPI_OBJECT, ATTACH_DATA, 0xFFFFFFFF)
        _add_outlook_mail(writer, inner, attached, {})

    properties += _outlook_property(MAPI_INTEGER, ATTACH_METHOD, method)
    writer.addEntry([*place, "__properties_version1.0"], properties)


def _outlook_property(kind: int, tag: int, value: int) -> bytes:
    """
    Build an entry of an Outlook property table
    """
    return struct.pack("<HHIII", kind, tag, FLAGS_READABLE_WRITABLE, value, 0)
