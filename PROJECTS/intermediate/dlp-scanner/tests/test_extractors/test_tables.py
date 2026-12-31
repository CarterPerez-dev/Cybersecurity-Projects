"""
©AngelaMos | 2026
test_tables.py

Tests for the headings and the lines of a table

A table is written as text with commas, and its labeled rows are compared
with what they should be. What can go wrong is a title above the headings,
a column without a name, or a table that has no headings at all.

Tests:
  label_rows() - which row holds the headings, and what a cell is called
  chunk_rows() - the line at which the next chunk starts

Connects to:
  tables.py - label_rows() and chunk_rows()
  plaintext.py, models.py - CHUNK_MAX_LINES and Location
"""

import pytest

from dlp_scanner.extractors.plaintext import CHUNK_MAX_LINES
from dlp_scanner.extractors.tables import chunk_rows, label_rows
from dlp_scanner.models import Location


def _label(table: str) -> list[str]:
    """
    Label the rows of a table written with one line per row
    """
    return list(label_rows(line.split(",") for line in table.split("\n")))


class TestHeadings:
    def test_every_cell_is_named_after_its_column(self) -> None:
        assert _label("name,ssn\nBob,456789012\nAnn,345678901") == [
            "name | ssn",
            "name: Bob | ssn: 456789012",
            "name: Ann | ssn: 345678901",
        ]

    @pytest.mark.parametrize(
        "above",
        [
            "Employee directory",
            "Employee directory,,\n,,",
            "Payroll Q3 2026,,",
            "Company,Acme,\nRun date,2026-12-22,\n,,",
        ],
    )
    def test_rows_above_the_headings_are_not_headings(self, above: str) -> None:
        rows = _label(f"{above}\nname,ssn,city\nBob,456789012,Berlin")
        assert rows[-1] == "name: Bob | ssn: 456789012 | city: Berlin"

    @pytest.mark.parametrize(
        ("headings",
         "data",
         "labeled"),
        [
            (
                "1st name,2nd name,ssn",
                "Bob,Lee,456789012",
                "Bob | Lee | ssn: 456789012",
            ),
            (",name,ssn",
             "0,Bob,456789012",
             "0 | name: Bob | ssn: 456789012"),
            (
                "name,ssn,,",
                "Bob,456789012,left early,again",
                "name: Bob | ssn: 456789012 | left early | again",
            ),
            (
                "Payroll,,\nname,ssn,2026",
                "Bob,456789012,9000",
                "name: Bob | ssn: 456789012 | 9000",
            ),
        ],
    )
    def test_columns_without_a_name_do_not_affect_the_others(
        self,
        headings: str,
        data: str,
        labeled: str,
    ) -> None:
        assert _label(f"{headings}\n{data}\n{data}")[-2 :] == [labeled, labeled]

    def test_placeholder_in_the_first_row_is_not_a_heading(self) -> None:
        rows = _label("name,ssn\nBob,N/A\nAnn,456789012")
        assert rows[-1] == "name: Ann | ssn: 456789012"

    def test_values_are_not_repeated_when_there_are_no_headings(self) -> None:
        rows = _label("bob@corp.org,456789012,AKIAIOSFODNN7EXAMPLE\n1,2,3")
        assert rows[-1] == "1 | 2 | 3"


class TestChunks:
    def test_lines_are_counted_across_chunks(self) -> None:
        location = Location(source_type = "file", uri = "a.csv", line = 1)
        rows = [["1\n2"], *([str(i)] for i in range(CHUNK_MAX_LINES))]
        first, second = chunk_rows(rows, location)
        assert first.location.line == 1
        assert second.location.line == CHUNK_MAX_LINES + 2
        assert second.text == str(CHUNK_MAX_LINES - 1)
