"""
©AngelaMos | 2026
test_finding_locations.py

Tests that a finding says where it was found

Most of them put an SSN at a known place, scan it, and look for that place
in the result or in a report. A text file has lines, a PDF pages, a workbook
sheets, a database tables and columns, and a capture packets and flows.

Tests:
  Lines - in text files, archives, CSV tables, and random texts
  Places - in all four report formats, and in a report that is saved
  Packets - numbers that count frames without TCP or UDP as well

Connects to:
  engine.py, cli.py - scan, and write or convert the reports
  scoring.py, captures.py - matches_to_findings(), and frames to scan
"""

import csv
import io
import json
import random
import sqlite3
import zipfile
from contextlib import closing
from pathlib import Path
from typing import Any

import dpkt
import openpyxl
import pymupdf
import pytest
from hypothesis import given
from hypothesis import strategies as st
from typer.testing import CliRunner

from dlp_scanner.cli import app
from dlp_scanner.config import ScanConfig
from dlp_scanner.constants import OutputFormat
from dlp_scanner.detectors.base import DetectorMatch
from dlp_scanner.engine import ScanEngine
from dlp_scanner.models import Finding, Location, ScanResult
from dlp_scanner.scoring import ReportPolicy, matches_to_findings
from tests.captures import (
    CLIENT,
    RESOLVER,
    SERVER,
    dns_query,
    http_request,
    http_response,
    tcp_frame,
    udp_frame,
    write_pcap,
)


SSN = "456-78-9012"
FORMATS: list[OutputFormat] = ["json", "sarif", "csv", "console"]
REQUEST_FLOW = f"{CLIENT}:40000 -> {SERVER}:80"
REPLY_FLOW = f"{SERVER}:80 -> {CLIENT}:40000"


def _scan(path: Path) -> ScanResult:
    """
    Scan a file with the default configuration
    """
    return ScanEngine(ScanConfig()).scan_files(str(path))


def _ssns(result: ScanResult) -> list[Location]:
    """
    List where SSNs were found
    """
    return [f.location for f in result.findings if f.rule_id == "PII_SSN"]


def _report(result: ScanResult, output_format: OutputFormat) -> str:
    """
    Write a report in one format
    """
    return ScanEngine(ScanConfig()).generate_report(result, output_format)


def _sarif_location(result: ScanResult) -> dict[str, Any]:
    """
    Read the location of the first SARIF result
    """
    run = json.loads(_report(result, "sarif"))["runs"][0]
    location: dict[str, Any] = run["results"][0]["locations"][0]
    return location


def _logical_locations(result: ScanResult) -> list[tuple[str, str]]:
    """
    List the kind and name of the logical locations of the first SARIF result
    """
    logical = _sarif_location(result)["logicalLocations"]
    return [(entry["kind"], entry["name"]) for entry in logical]


@pytest.fixture
def workbook(tmp_path: Path) -> Path:
    """
    Provide a workbook with an SSN on its second sheet
    """
    book = openpyxl.Workbook()
    assert book.active is not None
    book.active.title = "Cover"
    book.create_sheet("PayrollQ3").append(["ssn", SSN])
    book.save(tmp_path / "book.xlsx")
    return tmp_path / "book.xlsx"


@pytest.fixture
def document(tmp_path: Path) -> Path:
    """
    Provide a PDF with an SSN on its third page
    """
    pdf = pymupdf.open()
    for text in ("cover", "contents", f"Employee SSN: {SSN}"):
        pdf.new_page().insert_text((72, 72), text)
    pdf.save(str(tmp_path / "report.pdf"))
    return tmp_path / "report.pdf"


@pytest.fixture
def database(tmp_path: Path) -> ScanResult:
    """
    Provide the scan of a SQLite table with an SSN in an unlabeled column
    """
    path = tmp_path / "crm.db"
    with closing(sqlite3.connect(path)) as connection:
        connection.executescript(
            f"""
            CREATE TABLE people (id INTEGER, legacy_ref TEXT);
            INSERT INTO people VALUES (1, '{SSN}');
            """
        )
    return ScanEngine(ScanConfig()).scan_database(f"sqlite:///{path}")


def _capture(path: Path, frames: list[bytes]) -> ScanResult:
    """
    Save frames as a capture and scan it
    """
    engine = ScanEngine(ScanConfig())
    return engine.scan_network(write_pcap(path / "capture.pcap", frames))


class TestLinesOfTextFiles:
    def test_line_and_column_of_each_match(self, tmp_path: Path) -> None:
        lines = ["filler"] * 800
        for number, before in ((37, "SSN "), (300, "the ssn is "), (750, "")):
            lines[number - 1] = f"{before}{SSN}"
        path = tmp_path / "notes.txt"
        path.write_text("\n".join(lines) + "\n")
        places = [(place.line, place.column) for place in _ssns(_scan(path))]
        assert places == [(37, 5), (300, 12), (750, 1)]

    def test_windows_line_ends_and_two_matches_on_one_line(
        self,
        tmp_path: Path,
    ) -> None:
        path = tmp_path / "notes.txt"
        path.write_bytes(f"first\r\n\r\nssn {SSN} and ssn {SSN}\r\n".encode("utf-16"))
        places = [(place.line, place.column) for place in _ssns(_scan(path))]
        assert places == [(3, 5), (3, 25)]

    def test_file_that_does_not_parse_as_json(self, tmp_path: Path) -> None:
        path = tmp_path / "events.json"
        path.write_text('{"a": 1}\n{"ssn": "' + SSN + '"}\n')
        assert [(p.line, p.column) for p in _ssns(_scan(path))] == [(2, 10)]

    def test_member_of_an_archive(self, tmp_path: Path) -> None:
        path = tmp_path / "logs.zip"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("app.log", "started\n" * 611 + f"ssn {SSN}\n")
        place = _ssns(_scan(path))[0]
        assert place.uri == f"{path}!app.log"
        assert (place.line, place.column) == (612, 5)

    @given(
        lines = st.lists(
            st.text(alphabet = "ab \té\U0001f600",
                    max_size = 6),
            min_size = 1
        ),
        first_line = st.integers(1,
                                 10**6),
        data = st.data(),
    )
    def test_position_in_any_text(
        self,
        lines: list[str],
        first_line: int,
        data: st.DataObject,
    ) -> None:
        text = "\n".join(lines)
        index = data.draw(st.integers(0, len(lines) - 1))
        offset = data.draw(st.integers(0, len(lines[index])))
        start = sum(len(line) + 1 for line in lines[: index]) + offset
        match = DetectorMatch(
            rule_id = "CUSTOM",
            rule_name = "Custom",
            start = start,
            end = start,
            matched_text = "",
            score = 1.0,
        )
        finding = matches_to_findings(
            [match],
            text,
            Location(source_type = "file",
                     uri = "a",
                     line = first_line,
                     column = 1),
            ReportPolicy.from_config(ScanConfig()),
        )[0]
        assert finding.location.line == first_line + index
        assert finding.location.column == offset + 1


class TestLinesOfTables:
    def test_row_of_a_large_file(self, tmp_path: Path) -> None:
        rows = ["name,ssn", *(f"P{i},none" for i in range(900))]
        for line in (42, 700):
            rows[line - 1] = f"Jane,{SSN}"
        path = tmp_path / "staff.csv"
        path.write_text("\n".join(rows) + "\n")
        assert [place.line for place in _ssns(_scan(path))] == [42, 700]

    def test_blank_rows_and_line_breaks_inside_cells(self, tmp_path: Path) -> None:
        path = tmp_path / "staff.csv"
        path.write_text(f'name,note\n\n"A\nB","x\n\ny"\n,,\nJane,{SSN}\n', newline = "")
        written = path.read_text().splitlines()
        assert [place.line
                for place in _ssns(_scan(path))] == [written.index(f"Jane,{SSN}") + 1]

    def test_column_is_left_out_because_cells_are_labeled(self, tmp_path: Path) -> None:
        path = tmp_path / "staff.csv"
        path.write_text(f"name,ssn\nJane,{SSN}\n")
        assert _ssns(_scan(path))[0].column is None

    def test_random_tables(self, tmp_path: Path) -> None:
        rng = random.Random(11)
        for number in range(40):
            output = io.StringIO()
            writer = csv.writer(output, delimiter = rng.choice(",;|\t"))
            writer.writerow(["name", "note", "ssn"])
            for _ in range(rng.randint(5, 30)):
                writer.writerow(
                    [
                        "Jo",
                        rng.choice(["ok",
                                    "",
                                    "two\nlines",
                                    "a\r\nb\n\nc",
                                    'say "hi"']),
                        rng.choice(["none",
                                    ""])
                    ]
                )
            before = output.getvalue()
            writer.writerow(["Jane", "ok", SSN])
            path = tmp_path / f"{number}.csv"
            path.write_text(output.getvalue(), newline = "")
            assert _ssns(_scan(path))[0].line == before.count("\n") + 1


class TestSarifRegions:
    def test_text_file(self, tmp_path: Path) -> None:
        (tmp_path / "a.txt").write_text(f"first\nssn {SSN}\n")
        region = _sarif_location(_scan(tmp_path))["physicalLocation"]["region"]
        assert region == {"startLine": 2, "startColumn": 5}

    def test_columns_are_counted_in_characters(self, tmp_path: Path) -> None:
        (tmp_path / "a.txt").write_text(f"\U0001f600 ssn {SSN}\n")
        report = json.loads(_report(_scan(tmp_path), "sarif"))["runs"][0]
        assert report["columnKind"] == "unicodeCodePoints"
        place = report["results"][0]["locations"][0]["physicalLocation"]
        assert place["region"]["startColumn"] == 7

    def test_page_of_a_pdf_is_not_a_line(self, document: Path) -> None:
        result = _scan(document)
        assert "region" not in _sarif_location(result)["physicalLocation"]
        assert _logical_locations(result) == [("page", "3")]


class TestEveryFormatNamesThePlace:
    @pytest.mark.parametrize("output_format", FORMATS)
    def test_sheet_of_a_workbook(
        self,
        workbook: Path,
        output_format: OutputFormat,
    ) -> None:
        assert "PayrollQ3" in _report(_scan(workbook), output_format)

    @pytest.mark.parametrize("output_format", FORMATS)
    def test_column_of_a_database_table(
        self,
        database: ScanResult,
        output_format: OutputFormat,
    ) -> None:
        for finding in database.findings:
            finding.redacted_snippet = ""
        report = _report(database, output_format)
        assert "people" in report
        assert "legacy_ref" in report

    @pytest.mark.parametrize("output_format", FORMATS)
    def test_direction_of_a_network_flow(
        self,
        tmp_path: Path,
        output_format: OutputFormat,
    ) -> None:
        reply = tcp_frame(
            http_response(f'{{"ssn": "{SSN}"}}'),
            src = SERVER,
            dst = CLIENT,
            sport = 80,
            dport = 40000,
        )
        result = _capture(tmp_path, [tcp_frame(http_request("{}")), reply])
        assert REPLY_FLOW in _report(result, output_format)
        assert REQUEST_FLOW not in _report(result, output_format)

    def test_sarif_logical_locations(
        self,
        workbook: Path,
        database: ScanResult,
        tmp_path: Path,
    ) -> None:
        assert _logical_locations(_scan(workbook)) == [("sheet", "PayrollQ3")]
        assert _logical_locations(database) == [
            ("table",
             "people"),
            ("column",
             "legacy_ref"),
        ]
        result = _capture(tmp_path, [tcp_frame(http_request(f'{{"ssn": "{SSN}"}}'))])
        assert _logical_locations(result) == [("flow", REQUEST_FLOW)]

    def test_csv_columns(self, workbook: Path, database: ScanResult) -> None:
        for result, expected in (
            (_scan(workbook), {"sheet_name": "PayrollQ3"}),
            (database, {"table_name": "people", "column_name": "legacy_ref"}),
        ):
            row = next(csv.DictReader(io.StringIO(_report(result, "csv"))))
            assert {name: row[name] for name in expected} == expected


class TestPacketNumbers:
    def test_frames_without_tcp_or_udp_are_counted(self, tmp_path: Path) -> None:
        arp = bytes(
            dpkt.ethernet.Ethernet(
                type = dpkt.ethernet.ETH_TYPE_ARP,
                data = dpkt.arp.ARP(),
            )
        )
        lookup = udp_frame(
            dns_query("a" * 55 + ".evil.com"),
            dst = RESOLVER,
            sport = 5353,
            dport = 53,
        )
        result = _capture(tmp_path, [arp, tcp_frame(b"hello"), arp, lookup])
        place = result.findings[0].location
        assert result.findings[0].rule_id == "NET_DNS_EXFIL_LONG_LABEL"
        assert place.packet == 4
        assert place.flow == f"{CLIENT}:5353 -> {RESOLVER}:53"

    def test_volume_of_lookups_has_no_single_packet(self, tmp_path: Path) -> None:
        lookup = udp_frame(
            dns_query("data.evil.com",
                      dpkt.dns.DNS_TXT),
            dst = RESOLVER,
            dport = 53,
        )
        result = _capture(tmp_path, [lookup] * 20)
        assert [f.rule_id for f in result.findings] == ["NET_DNS_EXFIL_TXT_VOLUME"]
        assert result.findings[0].location.packet is None


class TestSavedReports:
    def test_json_holds_every_detail(self) -> None:
        place = Location(
            source_type = "file",
            uri = "a",
            line = 1,
            column = 2,
            page = 3,
            sheet_name = "s",
            table_name = "t",
            column_name = "c",
            packet = 4,
            flow = "f",
        )
        result = ScanResult(findings = [Finding(location = place)])
        written = json.loads(_report(result, "json"))["findings"][0]["location"]
        assert Location(**written) == place

    def test_converted_report_names_the_same_place(self, document: Path) -> None:
        runner = CliRunner()
        saved = str(document.with_suffix(".json"))
        runner.invoke(app, ["file", str(document), "-f", "json", "-o", saved])
        converted = runner.invoke(app, ["report", "convert", saved, "-f", "sarif"])
        assert converted.exit_code == 0
        location = json.loads(converted.stdout)["runs"][0]["results"][0]["locations"][0]
        assert location["logicalLocations"] == [{"name": "3", "kind": "page"}]
