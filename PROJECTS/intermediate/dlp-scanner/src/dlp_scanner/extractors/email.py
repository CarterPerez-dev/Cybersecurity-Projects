"""
©AngelaMos | 2026
email.py

Reads EML and Outlook MSG mails with their attachments

The plain text of a mail can be a mere note that the rest is in HTML, so
every version of the text is read. All but the first are marked with
is_other_version, so that a value is reported once. HTML is read without
its tags and again with them. Of the headers, only From, To, and Subject
are read, and Cc in EML files. Attachments go to MemberExtractor.

Key exports:
  EmlExtractor - extractor for .eml, built on the email package of Python
  MsgExtractor - extractor for .msg, built on extract_msg

Connects to:
  file_scanner.py - creates both extractors and reads is_other_version
  members.py - reads attachments and forwarded mails
  plaintext.py - guess_encoding() for the HTML and RTF of Outlook
"""

import email as email_lib
import mimetypes
import re
from collections.abc import Iterable, Iterator
from email import policy
from functools import partial
from html import unescape
from typing import Any, cast

from dlp_scanner.errors import ExtractionError
from dlp_scanner.extractors.base import Source
from dlp_scanner.extractors.members import Member, MemberExtractor
from dlp_scanner.extractors.plaintext import DEFAULT_ENCODING, guess_encoding
from dlp_scanner.models import Location, TextChunk


EMAIL_EXTENSIONS: frozenset[str] = frozenset({
    ".eml",
    ".msg",
})

HEADERS: tuple[str, ...] = ("From", "To", "Cc", "Subject")
UNNAMED_ATTACHMENT: str = "attachment"
FORWARDED_MAIL: str = "message/rfc822"
ALTERNATIVE: str = "multipart/alternative"
HTML: str = "text/html"
UNKNOWN_TYPE: str = "application/octet-stream"
MARKUP = re.compile(r"<[^<>]*>|&#\d{100,};?")


class EmlExtractor:
    """
    Extracts text from RFC 2822 EML files
    """
    def __init__(self, members: MemberExtractor) -> None:
        self._members = members

    @property
    def supported_extensions(self) -> frozenset[str]:
        """
        File extensions this extractor handles
        """
        return frozenset({".eml"})

    def extract(self, source: Source) -> Iterator[TextChunk]:
        """
        Parse EML and extract headers, body text and attachments
        """
        mail = email_lib.message_from_binary_file(
            source.file,
            policy = policy.default,
        )
        headers = [(name, mail.get(name)) for name in HEADERS]
        plain = mail.get_body(preferencelist = ["plain"])
        html = mail.get_body(preferencelist = ["html"])
        text = "" if plain is None else _read_text(plain)
        formatted: list[str] = []
        attachments: list[Member] = []

        for part, is_html_version in _list_parts(mail):
            if is_html_version or (part is html and not text.strip()):
                formatted.append(_read_text(part))
            elif part is not plain:
                attachments.append(_name_attachment(part))

        versions = [text, *_read_html("\n".join(formatted))]
        yield from _chunk_versions(headers, versions, source.location)
        yield from self._members.extract(source, attachments)


class MsgExtractor:
    """
    Extracts text from Outlook MSG files
    """
    def __init__(self, members: MemberExtractor) -> None:
        self._members = members

    @property
    def supported_extensions(self) -> frozenset[str]:
        """
        File extensions this extractor handles
        """
        return frozenset({".msg"})

    def extract(self, source: Source) -> Iterator[TextChunk]:
        """
        Parse MSG and extract headers, body text and attachments

        The library would turn RTF into plain text if there is none. That takes
        long and is left out, because the RTF is read as it is
        """
        import extract_msg
        from extract_msg.enums import BodyTypes, ErrorBehavior

        with extract_msg.Message(
                source.file,
                errorBehavior = ErrorBehavior.ATTACH_SUPPRESS_ALL,
                deencapsulationFunc = lambda *_: None,
        ) as mail:
            headers = [
                ("From",
                 mail.sender),
                ("To",
                 mail.to),
                ("Subject",
                 mail.subject),
            ]
            text = mail.body or ""
            html = mail.htmlBody if BodyTypes.HTML in mail.detectedBodies else b""
            rtf = _read_rtf(mail)
            versions = [text, *_read_html(_decode(html)), _decode(rtf or b"")]
            yield from _chunk_versions(headers, versions, source.location)

            attachments = (
                (
                    attachment.name or UNNAMED_ATTACHMENT,
                    partial(_read_outlook_attachment,
                            attachment),
                ) for attachment in mail.attachments
            )
            yield from self._members.extract(source, attachments)

            if rtf is None:
                raise ExtractionError("damaged RTF text")


def _chunk_versions(
    headers: Iterable[tuple[str,
                            Any]],
    versions: Iterable[str],
    location: Location,
) -> Iterator[TextChunk]:
    """
    Yield the headers of a mail with its text, then all other versions of that

    Most mails say the same in plain text and in HTML. In some, the plain text
    is only a note that there is a version in HTML
    """
    lines = [f"{name}: {value}" for name, value in headers if value]
    first, *others = [text for text in versions if text.strip()] or [""]

    text = "\n".join([*lines, first])
    if text.strip():
        yield TextChunk(text = text, location = location)
    for text in others:
        yield TextChunk(text = text, location = location, is_other_version = True)


def _read_html(html: str) -> list[str]:
    """
    Read HTML once without its tags and once with them

    The tags put many words of style between a label and its value. They can
    also have values of their own, as in links. No character has a number of
    a hundred digits, and Python raises an error if that is far exceeded, so
    such numbers are left out with the tags
    """
    return [unescape(MARKUP.sub(" ", html)), html]


def _read_text(part: Any) -> str:
    """
    Decode a text in a mail, also if its charset is unknown or makes no sense
    """
    try:
        return cast(str, part.get_content())
    except (LookupError, ValueError):
        content = cast(bytes, part.get_payload(decode = True))
        return content.decode(DEFAULT_ENCODING, errors = "replace")


def _list_parts(part: Any, in_alternative: bool = False) -> Iterator[tuple[Any, bool]]:
    """
    List every part of a mail, and tell if it belongs to the version in HTML

    Mail programs nest attachments in different ways, so they can be at any
    level, also in the middle of that version
    """
    kind = part.get_content_type()

    if part.is_multipart() and kind != FORWARDED_MAIL:
        for child in part.iter_parts():
            yield from _list_parts(child, in_alternative or kind == ALTERNATIVE)
        return

    yield part, in_alternative and kind == HTML and part.get_filename() is None


def _name_attachment(part: Any) -> Member:
    """
    Name an attachment so that its type can be told, with a way to read it
    """
    kind = part.get_content_type()
    name = part.get_filename() or UNNAMED_ATTACHMENT
    suffix = "" if kind == UNKNOWN_TYPE else mimetypes.guess_extension(kind) or ""
    if "." not in name or (kind == FORWARDED_MAIL and not name.endswith(suffix)):
        name += suffix
    return name, partial(_read_attachment, part)


def _read_attachment(part: Any) -> bytes:
    """
    Decode an attached file, or write a forwarded mail as a file of its own
    """
    if part.is_multipart():
        return cast(bytes, part.get_payload(0).as_bytes())
    return cast(bytes, part.get_payload(decode = True))


def _read_rtf(mail: Any) -> bytes | None:
    """
    Unpack the RTF text of an Outlook mail, or nothing if it is damaged
    """
    try:
        return cast(bytes, mail.rtfBody or b"")
    except Exception:
        return None


def _decode(content: bytes) -> str:
    """
    Decode the formatted text of an Outlook mail
    """
    return content.decode(guess_encoding(content), errors = "replace")


def _read_outlook_attachment(attachment: Any) -> bytes:
    """
    Read a file attached to an Outlook mail, or a mail as a file of its own

    An attachment can also be nothing but a link, which has no data
    """
    try:
        content = attachment.data
    except NotImplementedError:
        content = None

    if content is None:
        raise ExtractionError(f"{attachment.type.name.lower()} attachment")
    if isinstance(content, bytes):
        return content
    return cast(bytes, content.exportBytes())
