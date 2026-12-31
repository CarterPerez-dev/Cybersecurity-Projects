"""
©AngelaMos | 2026
report.py

Report commands of the CLI: convert and summary

Both start from the JSON report of an earlier scan. _load_report() turns
it back into a ScanResult and refuses any other file, because a file
without findings would pass for a clean scan. convert also prints the
errors of that scan to stderr, since a CSV report has no place for them.

Key exports:
  report_app - Typer group with both commands

Connects to:
  cli.py - mounts report_app
  scan.py - fail() ends a command with an error
  engine.py, console.py - write the other format and print the summary
  models.py - ScanResult, which the report is read into
"""

import json
from pathlib import Path
from typing import Annotated, cast

import typer

from dlp_scanner.commands.scan import fail
from dlp_scanner.constants import VALID_FORMATS, OutputFormat
from dlp_scanner.models import ScanResult
from dlp_scanner.reporters.base import printable


report_app = typer.Typer(help = "Report conversion and summary")


@report_app.command("convert")
def convert(
    input_file: Annotated[
        str,
        typer.Argument(help = "JSON scan results file"),
    ],
    output_format: Annotated[
        str,
        typer.Option(
            "--format",
            "-f",
            help = "Target format (json, sarif, csv)",
        ),
    ] = "sarif",
    output_file: Annotated[
        str,
        typer.Option(
            "--output",
            "-o",
            help = "Write converted report to file",
        ),
    ] = "",
) -> None:
    """
    Convert a JSON scan result to another format
    """
    from dlp_scanner.config import ScanConfig
    from dlp_scanner.engine import ScanEngine

    if output_format not in VALID_FORMATS:
        fail(f"Invalid format: {output_format}")

    result = _load_report(input_file)
    engine = ScanEngine(ScanConfig())
    output = engine.generate_report(result, cast(OutputFormat, output_format))

    for error in result.errors:
        typer.echo(printable(error), err = True)

    if output_file:
        Path(output_file).write_text(output, encoding = "utf-8", newline = "")
        typer.echo(f"Converted report written to "
                   f"{output_file}")
    else:
        typer.echo(output)


@report_app.command("summary")
def summary(
    input_file: Annotated[
        str,
        typer.Argument(help = "JSON scan results file"),
    ],
) -> None:
    """
    Print summary statistics from a scan result file
    """
    from dlp_scanner.reporters.console import (
        ConsoleReporter,
    )

    reporter = ConsoleReporter()
    reporter.display(_load_report(input_file))


def _load_report(input_file: str) -> ScanResult:
    """
    Read a JSON report back into the scan result it was written from

    Any other file is refused. It has no findings, so it would look like the
    report of a clean scan
    """
    from pydantic import TypeAdapter

    try:
        report = json.loads(Path(input_file).read_bytes())
        fields = {**report["scan_metadata"], "findings": report["findings"]}
        return TypeAdapter(ScanResult).validate_python(fields)
    except OSError as exc:
        fail(f"Cannot read {input_file}: {exc.strerror}")
    except (KeyError, RecursionError, TypeError, ValueError):
        fail(f"Not a dlp-scan JSON report: {input_file}")
