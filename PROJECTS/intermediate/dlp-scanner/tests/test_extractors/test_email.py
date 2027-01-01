"""
©AngelaMos | 2026
test_email.py

Tests for scanning EML and Outlook MSG mails

A mail can hold its text as plain text, as HTML, and as RTF. Whatever
versions there are, a value in them has to be found, and only once.
Attachments have to be read wherever a mail program puts them.

Tests:
  EmlExtractor - versions, attachments, forwarded mails, and charsets
  MsgExtractor - versions, attached mails, and links to files

Connects to:
  file_scanner.py - FileScanner
  documents.py - mail_file(), outlook_file(), and files to attach
  cli.py - app, to see that the log quotes no mail
"""

from email.message import EmailMessage
from pathlib import Path

import pytest
from compressed_rtf import compress
from typer.testing import CliRunner

from dlp_scanner.cli import app
from dlp_scanner.config import ScanConfig
from dlp_scanner.detectors.registry import DetectorRegistry
from dlp_scanner.models import ScanResult
from dlp_scanner.scanners.file_scanner import FileScanner
from tests.documents import (
    BODY_HTML,
    BODY_RTF,
    mail_file,
    outlook_file,
    pdf_file,
    zip_file,
)


SSN = "456-78-9012"
OTHER_SSN = "234-56-7890"
CSV = f"name,ssn\nAnn,{SSN}\n".encode()
PIXEL = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"


def _scan(path: Path, content: bytes) -> ScanResult:
    """
    Write a mail and scan it with the default configuration
    """
    path.write_bytes(content)
    return FileScanner(ScanConfig(), DetectorRegistry()).scan(str(path))


def _places(result: ScanResult) -> list[str]:
    """
    List the parts of a mail that hold an SSN
    """
    return [
        finding.location.uri.partition("!")[2]
        for finding in result.findings
        if finding.rule_id == "PII_SSN"
    ]


def _part(kind: str, content: bytes, name: str | None = None) -> EmailMessage:
    """
    Build one part of a mail
    """
    part = EmailMessage()
    maintype, subtype = kind.split("/")
    part.set_content(content, maintype = maintype, subtype = subtype, filename = name)
    return part


def _combine(kind: str, *parts: EmailMessage) -> EmailMessage:
    """
    Build a mail or a part of one from several parts
    """
    combined = EmailMessage()
    combined["Content-Type"] = f"multipart/{kind}"
    combined.set_payload(list(parts))
    return combined


NOTE = "This message is in HTML. Please use another program to read it."
RESET_TOKEN = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.dozjgNryP4J3"
CELL = '<td style="font-family: Arial, sans-serif; margin: 0 0 0 0; color: black">'
VALUES = {
    "PII_SSN": ("ssn",
                "456789012",
                "<b>456789012</b>"),
    "FIN_CREDIT_CARD_VISA": (
        "card",
        "4532 0151 1283 0366",
        "4532&nbsp;0151&nbsp;1283&nbsp;0366",
    ),
    "PII_EMAIL": (
        "email",
        "ann.lee@corp.org",
        '<a href="mailto:ann.lee@corp.org">ann.lee&#64;corp.org</a>',
    ),
    "PII_PHONE": (
        "phone",
        "(212) 555-0147",
        '<a href="tel:+12125550147">(212)&nbsp;555-0147</a>',
    ),
    "CRED_GENERIC_API_KEY": (
        "api key",
        "Zk3v9QmT7xLr2Wd8Bn5YcH1p",
        "<code>Zk3v9QmT7xLr2Wd8Bn5YcH1p</code>",
    ),
}


class TestBothVersionsOfAText:
    @pytest.mark.parametrize(
        "plain",
        [
            NOTE,
            "Your {name} ends in {end}. Open the HTML version to see it.",
            "{name}: {value}.",
            "{name}: *{value}*",
            "{name}: _{value}_",
        ],
        ids = ["note",
               "end of the value",
               "value",
               "bold value",
               "italic value"],
    )
    @pytest.mark.parametrize("rule_id", VALUES)
    def test_value_is_reported_once(
        self,
        tmp_path: Path,
        rule_id: str,
        plain: str,
    ) -> None:
        name, value, markup = VALUES[rule_id]
        text = plain.format(name = name, value = value, end = value[-4 :])
        html = f"<table><tr>{CELL}{name}:</td>{CELL}{markup}.</td></tr></table>"
        mail = _combine(
            "alternative",
            _part("text/plain",
                  text.encode()),
            _part("text/html",
                  html.encode()),
        )
        result = _scan(tmp_path / "a.eml", bytes(mail))
        assert [finding.rule_id for finding in result.findings] == [rule_id]
        assert result.errors == []

    def test_value_that_is_only_in_a_link(self, tmp_path: Path) -> None:
        link = f'<a href="https://corp.org/reset?t={RESET_TOKEN}">New password</a>'
        html = _part("text/html", link.encode())
        both = _combine("alternative", _part("text/plain", NOTE.encode()), html)
        for mail in (html, both):
            result = _scan(tmp_path / "a.eml", bytes(mail))
            assert [finding.rule_id for finding in result.findings] == ["CRED_JWT"]

    def test_every_piece_of_the_html_version_is_read(self, tmp_path: Path) -> None:
        pieces = _combine(
            "mixed",
            _part("text/html",
                  f"<p>first {SSN}</p>".encode()),
            _part("application/pdf",
                  pdf_file(f"SSN {OTHER_SSN}"),
                  "staff.pdf"),
            _part("text/html",
                  f"<p>last {OTHER_SSN}</p>".encode()),
        )
        note = _part("text/plain", NOTE.encode())
        for mail in (_combine("alternative", note, pieces), pieces):
            result = _scan(tmp_path / "a.eml", bytes(mail))
            assert len(_places(result)) == 3
            assert result.errors == []

    def test_character_with_an_endless_number(self, tmp_path: Path) -> None:
        html = f"<p>ssn {SSN} &#{'9' * 5000}; &#52;</p>".encode()
        mail = _combine(
            "alternative",
            _part("text/plain",
                  NOTE.encode()),
            _part("text/html",
                  html),
        )
        result = _scan(tmp_path / "a.eml", bytes(mail))
        assert _places(result) == [""]
        assert result.errors == []

    @pytest.mark.parametrize("charset", ["x-unknown", "undefined", "utf-8\0"])
    @pytest.mark.parametrize("kind", ["plain", "html"])
    def test_text_in_a_charset_that_makes_no_sense(
        self,
        tmp_path: Path,
        kind: str,
        charset: str,
    ) -> None:
        texts = {"plain": NOTE, "html": "<p>hello</p>", kind: f"<p>ssn {SSN}</p>"}
        parts = "".join(
            f"--x\nContent-Type: text/{name}; charset={charset}\n\n{text}\n"
            for name, text in texts.items()
        )
        mail = f"Content-Type: multipart/alternative; boundary=x\n\n{parts}--x--\n"
        result = _scan(tmp_path / "a.eml", mail.encode())
        assert _places(result) == [""]
        assert result.errors == []


class TestEml:
    def test_attachment_nested_with_the_html_version(self, tmp_path: Path) -> None:
        html = f"<p>see <b>attached</b>, ssn {OTHER_SSN}</p>".encode()
        mail = _combine(
            "alternative",
            _part("text/plain",
                  f"see attached, ssn {OTHER_SSN}".encode()),
            _combine(
                "mixed",
                _part("text/html",
                      html),
                _part("application/pdf",
                      pdf_file(f"SSN {SSN}"),
                      "staff.pdf"),
                _part("text/html",
                      b"<br>"),
            ),
        )
        assert _places(_scan(tmp_path / "a.eml", bytes(mail))) == ["", "staff.pdf"]

    def test_html_is_read_if_there_is_no_plain_text(self, tmp_path: Path) -> None:
        html = _part("text/html", f"<p>ssn {SSN}</p>".encode())
        for plain in (b"", b" \n"):
            mail = _combine("alternative", _part("text/plain", plain), html)
            assert _places(_scan(tmp_path / "a.eml", bytes(mail))) == [""]

    def test_attached_html_page_is_read(self, tmp_path: Path) -> None:
        page = _part("text/html", f"<p>ssn {SSN}</p>".encode(), "report.html")
        mail = _combine("mixed", _part("text/plain", b"see attached"), page)
        assert _places(_scan(tmp_path / "a.eml", bytes(mail))) == ["report.html"]

    def test_text_after_an_attachment_is_read(self, tmp_path: Path) -> None:
        mail = _combine(
            "mixed",
            _part("text/plain",
                  b"first"),
            _part("image/png",
                  PIXEL,
                  "logo.png"),
            _part("text/plain",
                  f"and the ssn is {SSN}".encode()),
        )
        result = _scan(tmp_path / "a.eml", bytes(mail))
        assert _places(result) == ["attachment.txt"]
        assert result.errors == []

    @pytest.mark.parametrize(
        ("kind",
         "content",
         "name"),
        [
            ("application/pdf",
             pdf_file(f"SSN {SSN}"),
             "attachment.pdf"),
            ("application/zip",
             zip_file({"a.csv": CSV}),
             "attachment.zip!a.csv"),
            ("text/csv",
             CSV,
             "attachment.csv"),
        ],
    )
    def test_attachment_without_a_name_is_read_by_its_type(
        self,
        tmp_path: Path,
        kind: str,
        content: bytes,
        name: str,
    ) -> None:
        mail = _combine("mixed", _part("text/plain", b"hi"), _part(kind, content))
        assert _places(_scan(tmp_path / "a.eml", bytes(mail))) == [name]
        assert _places(_scan(tmp_path / "a.eml", bytes(_part(kind, content)))) == [name]

    @pytest.mark.parametrize("name", [None, "Re: staff data", "staff.docx", "x.eml"])
    def test_forwarded_mail_is_read_with_its_attachments(
        self,
        tmp_path: Path,
        name: str | None,
    ) -> None:
        inner = EmailMessage()
        inner["From"], inner["Subject"] = "a@x.org", "staff"
        inner.set_content(f"the ssn is {OTHER_SSN}")
        inner.add_attachment(
            CSV,
            maintype = "text",
            subtype = "csv",
            filename = "s.csv"
        )
        mail = EmailMessage()
        mail.set_content("see below")
        mail.add_attachment(inner, filename = name)
        shown = name if name == "x.eml" else f"{name or 'attachment'}.eml"
        result = _scan(tmp_path / "a.eml", bytes(mail))
        assert _places(result) == [shown, f"{shown}!s.csv"]
        assert result.errors == []

    def test_unreadable_attachment_does_not_hide_the_rest(self, tmp_path: Path) -> None:
        files = {"broken.pdf": b"not a PDF", "staff.csv": CSV}
        result = _scan(tmp_path / "a.eml", mail_file(f"ssn {OTHER_SSN}", files))
        assert _places(result) == ["", "staff.csv"]
        assert "broken.pdf" in result.errors[0]
        assert result.targets_scanned == 0


class TestOutlook:
    HTML = f"<html><body><p>ssn {SSN}</p></body></html>".encode()
    RTF = compress((r"{\rtf1\ansi\pard\fs20 ssn " + SSN + r"\par}").encode())

    @pytest.mark.parametrize("text", [None, "", NOTE, f"ssn {SSN}."])
    @pytest.mark.parametrize(
        "formatted",
        [
            {
                BODY_HTML: HTML
            },
            {
                BODY_RTF: RTF
            },
            {
                BODY_HTML: HTML,
                BODY_RTF: RTF
            },
            {
                BODY_HTML: b"",
                BODY_RTF: RTF
            },
        ],
        ids = ["html",
               "rtf",
               "both",
               "empty html and rtf"],
    )
    def test_value_is_found_once_in_whatever_versions_there_are(
        self,
        tmp_path: Path,
        text: str | None,
        formatted: dict[int,
                        bytes],
    ) -> None:
        mail = outlook_file(text, {"staff.csv": CSV}, formatted)
        result = _scan(tmp_path / "a.msg", mail)
        assert _places(result) == ["", "staff.csv"]
        assert result.errors == []

    def test_damaged_rtf_does_not_hide_the_rest(self, tmp_path: Path) -> None:
        damaged = self.RTF[:-3] + bytes(3)
        mail = outlook_file(f"ssn {SSN}", {"staff.csv": CSV}, {BODY_RTF: damaged})
        path = tmp_path / "a.msg"
        result = _scan(path, mail)
        assert _places(result) == ["", "staff.csv"]
        assert result.errors == [f"Not fully scanned: {path} (damaged RTF text)"]
        assert result.targets_scanned == 0

    def test_attached_mail_is_read_with_its_attachments(self, tmp_path: Path) -> None:
        inner = (f"the ssn is {OTHER_SSN}", {"staff.csv": CSV})
        result = _scan(tmp_path / "a.msg", outlook_file("see below", {"Re: x": inner}))
        assert _places(result) == ["Re: x.msg", "Re: x.msg!staff.csv"]
        assert result.errors == []

    def test_link_to_a_file_is_reported_and_the_rest_is_read(
        self,
        tmp_path: Path,
    ) -> None:
        files = {"plan.docx": None, "staff.csv": CSV}
        result = _scan(tmp_path / "a.msg", outlook_file(f"ssn {OTHER_SSN}", files))
        assert _places(result) == ["", "staff.csv"]
        assert "plan.docx (unsupported attachment)" in result.errors[0]
        assert result.targets_scanned == 0

    def test_log_does_not_quote_a_mail_that_cannot_be_read_completely(
        self,
        tmp_path: Path,
    ) -> None:
        path = tmp_path / "a.msg"
        path.write_bytes(
            outlook_file(f"ssn {OTHER_SSN}",
                         {
                             "x.docx": None,
                             "a.csv": CSV
                         })
        )
        result = CliRunner().invoke(app, ["-v", "file", str(path), "-f", "json"])
        assert "x.docx" in result.stderr
        assert SSN not in result.stdout + result.stderr
        assert OTHER_SSN not in result.stdout + result.stderr
        assert "Traceback" not in result.stderr
