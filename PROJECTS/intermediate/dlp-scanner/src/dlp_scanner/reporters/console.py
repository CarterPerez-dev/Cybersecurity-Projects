"""
©AngelaMos | 2026
console.py

Report for people, as a table or as plain text

display() draws the colored table that a scan prints. generate() writes
one line for each finding, which is what a console report looks like in a
file. Scanned text goes into the table as a Text object, because Rich
reads square brackets in a plain string as markup. A scan with errors and
without findings is called incomplete and not clean.

Key exports:
  ConsoleReporter - display() for a terminal and generate() for a file

Connects to:
  engine.py, report.py - create the reporter
  base.py, constants.py - printable() and SEVERITY_COLORS
  models.py - Finding, Location, and ScanResult
"""

from rich.console import Console
from rich.table import Table
from rich.text import Text

from dlp_scanner.constants import SEVERITY_COLORS
from dlp_scanner.models import Finding, Location, ScanResult
from dlp_scanner.reporters.base import printable


TRUNCATE_SNIPPET: int = 60
DEFAULT_COLOR: str = "white"
CLEAN_COLOR: str = "green"
INCOMPLETE_COLOR: str = "yellow"


class ConsoleReporter:
    """
    Rich console output with severity-colored tables

    Text that comes from the scanned data is always wrapped in Text, because
    Rich would read square brackets in a plain string as markup
    """
    def __init__(
        self,
        console: Console | None = None,
    ) -> None:
        self._console = console or Console()

    def generate(self, result: ScanResult) -> str:
        """
        Generate a plain-text report with one line per finding and error
        """
        lines: list[str] = []
        lines.append(
            f"Scan {result.scan_id} | "
            f"{len(result.findings)} findings | "
            f"{result.targets_scanned} targets"
        )
        lines.append("")

        for finding in result.findings:
            details = _describe_details(finding.location)
            place = _describe_position(finding.location)
            lines.append(
                f"[{finding.severity.upper()}] "
                f"{finding.rule_name} | "
                f"{place}{f' ({details})' if details else ''} | "
                f"{finding.confidence:.0%} | "
                f"{_shorten(finding.redacted_snippet)} | "
                f"{', '.join(finding.compliance_frameworks)}"
            )

        lines.extend(f"[ERROR] {error}" for error in result.errors)
        lines.append("")
        lines.append(
            f"Summary: {_summarize(result).plain} "
            f"({result.targets_scanned} targets scanned)"
        )
        return "\n".join(printable(line) for line in lines)

    def display(self, result: ScanResult) -> None:
        """
        Print Rich-formatted table to console
        """
        self._console.print()

        if result.findings:
            self._console.print(_build_table(result.findings))
        elif not result.errors:
            self._console.print(Text("No findings detected.", style = CLEAN_COLOR))

        self._console.print()
        self._console.print(
            Text.assemble(
                "Summary: ",
                _summarize(result),
                f" ({result.targets_scanned} targets)"
            )
        )

        if result.errors:
            self._console.print()
            self._console.print(
                Text(
                    f"The scan is incomplete, {len(result.errors)} error(s):",
                    style = INCOMPLETE_COLOR,
                )
            )
            for error in result.errors:
                self._console.print(Text(f"  {printable(error)}"))


def _build_table(findings: list[Finding]) -> Table:
    """
    Lay out findings so that a narrow terminal folds cells and drops none
    """
    table = Table(
        title = f"DLP Scan Results ({len(findings)} findings)",
        show_lines = True,
    )
    table.add_column("Severity", overflow = "fold", justify = "center")
    for heading in ("Rule", "Location", "Confidence", "Snippet", "Compliance"):
        table.add_column(heading, overflow = "fold")

    for finding in findings:
        place = [
            _describe_position(finding.location),
            _describe_details(finding.location),
        ]
        table.add_row(
            Text(
                printable(finding.severity.upper()),
                style = SEVERITY_COLORS.get(finding.severity,
                                            DEFAULT_COLOR),
            ),
            Text(printable(finding.rule_name)),
            Text("\n".join(printable(part) for part in place if part)),
            f"{finding.confidence:.0%}",
            Text(printable(_shorten(finding.redacted_snippet))),
            Text("\n".join(printable(name) for name in finding.compliance_frameworks)),
        )

    return table


def _describe_position(location: Location) -> str:
    """
    Write a location as "file:line:column", as far as it is known
    """
    position = (location.uri, location.line, location.column)
    return ":".join(str(part) for part in position if part is not None)


def _describe_details(location: Location) -> str:
    """
    Write what else is known about a location, such as "sheet Q3"
    """
    return ", ".join(f"{kind} {name}" for kind, name in location.details)


def _shorten(snippet: str) -> str:
    """
    Cut a snippet to a length that fits a table
    """
    if len(snippet) <= TRUNCATE_SNIPPET:
        return snippet
    return f"{snippet[: TRUNCATE_SNIPPET]}..."


def _summarize(result: ScanResult) -> Text:
    """
    Count the findings of each severity

    A scan without findings is only clean if it has no errors either
    """
    counts = result.findings_by_severity
    parts = [
        Text(f"{severity}: {counts[severity]}",
             style = color)
        for severity, color in SEVERITY_COLORS.items()
        if counts[severity] > 0
    ]
    if parts:
        return Text(" | ").join(parts)
    if result.errors:
        return Text("incomplete", style = INCOMPLETE_COLOR)
    return Text("clean", style = CLEAN_COLOR)
