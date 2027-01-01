"""
©AngelaMos | 2026
values.py

Puts the keys in front of every value of a nested document

{"employee": {"ssn": 456789012}} becomes "employee/ssn: 456789012", so
that the keys count as context for the value. Whole numbers are written
out like text. Dates, flags, and fractions are left out, because they
cannot be an identifier. A key whose value is left out or empty is lost
with it, even if the key is an email address.

Key exports:
  label_values() - one line for each value of a document
  chunk_values() - groups these lines into TextChunks

Connects to:
  structured.py - JSON, YAML, Parquet, and Avro files
  db_scanner.py - values in the rows of a database
  office.py - chunk_values() for the notes in a workbook
  plaintext.py, limits.py - batch_lines() and ExpansionLimit
"""

from collections.abc import Iterable, Iterator
from datetime import date, time, timedelta
from decimal import Decimal
from typing import Any

from dlp_scanner.extractors.plaintext import DEFAULT_ENCODING, batch_lines
from dlp_scanner.limits import ExpansionLimit
from dlp_scanner.models import Location, TextChunk


KEY_SEPARATOR: str = "/"
LABEL_NORMAL_CHARS: int = 100


def label_values(
    document: Any,
    name: str = "",
    expansion: ExpansionLimit | None = None,
) -> Iterator[str]:
    """
    Write every value of a nested document as "key/path: value"

    A list or mapping that is used in several places, as by the aliases of a
    YAML file, is read once. A few hundred bytes of aliases to aliases can
    otherwise stand for billions of values.

    Values and overlong labels count towards the limit, because one text can
    be used many times as well. Labels of normal length do not count. In a
    table of small numbers they are most of the text
    """
    seen: set[int] = set()
    levels = [iter([(name, document)])]

    while levels:
        for path, value in levels[-1]:
            if isinstance(value, dict | list | tuple):
                if id(value) not in seen:
                    seen.add(id(value))
                    levels.append(_name_items(path, value))
                    break
            elif text := _to_text(value):
                if expansion is not None:
                    excess = max(0, len(path) - LABEL_NORMAL_CHARS)
                    expansion.count_streamed(len(text) + excess)
                yield f"{path}: {text}" if path else text
        else:
            levels.pop()


def chunk_values(values: Iterable[str], location: Location) -> Iterator[TextChunk]:
    """
    Group labeled values into chunks with one value per line
    """
    for batch in batch_lines(values):
        yield TextChunk(text = "\n".join(batch), location = location)


def _name_items(path: str, container: Any) -> Iterator[tuple[str, Any]]:
    """
    Name the values of a mapping after their keys, and list items after the list

    A dot between the keys could join them to something else. The package
    "eslint@9.39.1" with the key "resolution" would become an email address
    """
    if isinstance(container, dict):
        for key, value in container.items():
            yield f"{path}{KEY_SEPARATOR}{key}" if path else str(key), value
    else:
        for item in container:
            yield path, item


def _to_text(value: Any) -> str:
    """
    Write a value as text, or as nothing if it cannot be an identifier

    Card numbers and SSNs are often stored as numbers. A fraction is not one
    of them, but its digits can look like it
    """
    if value is None or isinstance(value, bool | date | time | timedelta):
        return ""
    if isinstance(value, float) and not value.is_integer():
        return ""
    if isinstance(value, Decimal):
        return f"{value:f}" if value == value.to_integral_value() else ""
    if isinstance(value, bytes):
        value = value.decode(DEFAULT_ENCODING, errors = "replace")

    text = str(value)
    return text if text.strip() else ""
