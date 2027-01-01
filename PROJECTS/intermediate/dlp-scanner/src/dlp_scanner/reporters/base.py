"""
©AngelaMos | 2026
base.py

Helpers that make scanned text safe to print and to write

File names and snippets come from the scanned data. They can hold
characters that UTF-8 cannot carry, and escape sequences that a terminal
obeys, which could clear the screen or fake a line of the report. The four
reporters have the method of the Reporter protocol, but nothing imports
it.

Key exports:
  encodable() - escapes what UTF-8 cannot carry
  printable() - puts text on one line and spells out control characters
  to_json() - writes a document as JSON
  Reporter - protocol with generate()

Connects to:
  json_report.py, sarif.py - write their documents with to_json()
  csv_report.py - passes its cells through encodable()
  console.py, report.py - pass text through printable()
"""

import json
import re
from typing import Any, Protocol

from dlp_scanner.models import ScanResult


CONTROL_CHARACTER = re.compile(
    r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]"
)


class Reporter(Protocol):
    """
    Protocol for all report output formats
    """
    def generate(self, result: ScanResult) -> str:
        """
        Generate report content as a string that encodes to UTF-8
        """
        ...


def encodable(value: Any) -> Any:
    """
    Escape the characters of a text or document that UTF-8 cannot carry

    File names and JSON strings can hold half of a surrogate pair
    """
    if isinstance(value, str):
        return value.encode("utf-8", errors = "backslashreplace").decode("utf-8")
    if isinstance(value, dict):
        return {key: encodable(item) for key, item in value.items()}
    if isinstance(value, list):
        return [encodable(item) for item in value]
    return value


def to_json(document: dict[str, Any]) -> str:
    """
    Write a document as indented JSON that encodes to UTF-8
    """
    return json.dumps(encodable(document), indent = 2, ensure_ascii = False)


def printable(text: str) -> str:
    """
    Put text on one line and spell out what a terminal would obey, not show

    Scanned text and file names can hold escape sequences that clear the
    screen, set the window title, or reverse the order of the letters. With a
    line break they could fake a line of the report
    """
    line: str = encodable(text.replace("\n", " "))
    return CONTROL_CHARACTER.sub(
        lambda character: character.group().encode("unicode_escape").decode("ascii"),
        line,
    )
