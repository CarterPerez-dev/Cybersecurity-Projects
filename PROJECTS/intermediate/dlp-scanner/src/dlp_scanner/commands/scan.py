"""
©AngelaMos | 2026
scan.py

Scan commands of the CLI: file, db, and network

All three hand over to _run_scan(). It loads the config, puts the options
of the command line on top, sets up logging, runs the scan, and prints or
writes the report. The exit code is 1 if the result has errors, and 0 if
it only has findings.

Key exports:
  register() - adds scan_file(), scan_db(), and scan_network() to an app
  fail() - prints a message to stderr and exits with 1

Connects to:
  cli.py - calls register() and fills the context
  report.py - imports fail()
  config.py, log.py - load the settings and set up logging
  engine.py - ScanEngine runs the scan and writes the report
"""

from pathlib import Path
from typing import Annotated, Any, NoReturn, cast

import typer

from dlp_scanner.constants import VALID_FORMATS, OutputFormat


FORMAT_HELP: str = (
    "Output format (console, json, sarif, csv). "
    "Default: console, or the one in the config file"
)
OUTPUT_HELP: str = "Write report to file"


def scan_file(
    ctx: typer.Context,
    target: Annotated[
        str,
        typer.Argument(help = "File or directory path"),
    ],
    output_format: Annotated[
        str,
        typer.Option(
            "--format",
            "-f",
            help = FORMAT_HELP,
        ),
    ] = "",
    output_file: Annotated[
        str,
        typer.Option(
            "--output",
            "-o",
            help = OUTPUT_HELP,
        ),
    ] = "",
) -> None:
    """
    Scan files and directories for sensitive data
    """
    _run_scan(ctx, "file", target, output_format, output_file)


def scan_db(
    ctx: typer.Context,
    target: Annotated[
        str,
        typer.Argument(help = "Database connection URI"),
    ],
    output_format: Annotated[
        str,
        typer.Option(
            "--format",
            "-f",
            help = FORMAT_HELP,
        ),
    ] = "",
    output_file: Annotated[
        str,
        typer.Option(
            "--output",
            "-o",
            help = OUTPUT_HELP,
        ),
    ] = "",
) -> None:
    """
    Scan database tables for sensitive data
    """
    _run_scan(ctx, "db", target, output_format, output_file)


def scan_network(
    ctx: typer.Context,
    target: Annotated[
        str,
        typer.Argument(help = "PCAP file path"),
    ],
    output_format: Annotated[
        str,
        typer.Option(
            "--format",
            "-f",
            help = FORMAT_HELP,
        ),
    ] = "",
    output_file: Annotated[
        str,
        typer.Option(
            "--output",
            "-o",
            help = OUTPUT_HELP,
        ),
    ] = "",
) -> None:
    """
    Scan network capture files for sensitive data in transit
    """
    _run_scan(
        ctx,
        "network",
        target,
        output_format,
        output_file,
    )


def register(app: typer.Typer) -> None:
    """
    Register scan commands on the root app
    """
    app.command("file")(scan_file)
    app.command("db")(scan_db)
    app.command("network")(scan_network)


def _run_scan(
    ctx: typer.Context,
    scan_type: str,
    target: str,
    output_format: str,
    output_file: str,
) -> None:
    """
    Shared scan execution logic
    """
    import structlog

    from dlp_scanner.config import find_config, load_config
    from dlp_scanner.engine import ScanEngine
    from dlp_scanner.log import configure_logging

    if output_format and output_format not in VALID_FORMATS:
        fail(
            f"Invalid format: {output_format}. "
            f"Choose from: "
            f"{', '.join(sorted(VALID_FORMATS))}"
        )

    obj: dict[str, Any] = ctx.ensure_object(dict)
    config_option: str = obj.get("config_path", "")
    config_path = Path(config_option) if config_option else find_config()
    if config_path is not None and not config_path.exists():
        fail(f"Config file not found: {config_path}")

    try:
        config = load_config(config_path)
    except (OSError, TypeError, ValueError) as exc:
        fail(f"Invalid config file {config_path}: {exc}")

    if output_format:
        config.output.format = cast(OutputFormat, output_format)
    if output_file:
        config.output.output_file = output_file
    if obj.get("verbose", False):
        config.output.verbose = True

    try:
        configure_logging(
            level = config.log_level,
            json_output = config.logging.json_output,
            log_file = config.logging.log_file,
            colors = config.output.color,
        )
    except OSError as exc:
        fail(f"Cannot write log file: {exc}")

    if config_path is not None:
        structlog.get_logger().info("config_loaded", path = str(config_path))

    engine = ScanEngine(config)

    scan_methods = {
        "file": engine.scan_files,
        "db": engine.scan_database,
        "network": engine.scan_network,
    }

    result = scan_methods[scan_type](target)

    if config.output.output_file:
        engine.write_report(result, config.output.output_file)
        typer.echo(f"Report written to {config.output.output_file}")
    elif config.output.format == "console":
        engine.display_console(result)
    else:
        output = engine.generate_report(result)
        typer.echo(output)

    if result.errors:
        raise typer.Exit(code = 1)


def fail(message: str) -> NoReturn:
    """
    Print an error and exit with status 1
    """
    typer.echo(message, err = True)
    raise typer.Exit(code = 1)
