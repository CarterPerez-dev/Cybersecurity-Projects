"""
©AngelaMos | 2026
main.py

Command line of the tracer, which ties the other modules together

The rules see every event that the loaded probes report, also those that the
filters drop, because the reverse shell rule builds its history from them. The
option -t loads only the probes of its category, so the rule needs -t all to see
both the connection and the start of the shell. An event that is shown goes to
the file given with -o first, in case the terminal or the program behind the
pipe is gone. Status messages go to stderr, which leaves stdout to the events.

Key exports:
  app - The Typer application behind the ebpf-tracer command

Connects to:
  loader.py - checks root and kernel, then calls on_event() for each record
  processor.py - parses, filters and enriches the event
  detector.py - DetectionEngine evaluates it
  renderer.py - prints it and writes the file
"""
from __future__ import annotations

import io
import sys
from pathlib import Path
from typing import Any

import typer
from rich.console import Console

from .config import OutputFormat, Severity, TracerType
from .detector import DetectionEngine
from .loader import (
    TracerLoader,
    check_kernel_version,
    check_privileges,
)
from .processor import (
    enrich_event,
    parse_raw_event,
    should_include,
)
from .renderer import (
    FileRenderer,
    TableRenderer,
    create_renderer,
)


app = typer.Typer(
    name = "ebpf-tracer",
    help = "Real-time syscall tracing with eBPF",
    add_completion = False,
)

console = Console()
status = Console(stderr = True)

VERSION = "1.0.0"


def _version_callback(value: bool) -> None:
    """
    Print version and exit
    """
    if value:
        console.print(f"ebpf-tracer v{VERSION}")
        raise typer.Exit()


def _open_log(path: Path) -> FileRenderer:
    """
    Open the event file or reject the option that names it
    """
    try:
        return FileRenderer(path)
    except OSError as error:
        raise typer.BadParameter(
            f"cannot write to {path}: {error.strerror}",
            param_hint = "--output",
        ) from error


@app.command()
def trace(
    format: OutputFormat = typer.Option(
        "live",
        "--format",
        "-f",
        help = "Output format",
    ),
    severity: Severity = typer.Option(
        "LOW",
        "--severity",
        "-s",
        help = "Minimum severity level",
    ),
    pid: int | None = typer.Option(
        None,
        "--pid",
        "-p",
        help = "Filter by PID",
    ),
    comm: str | None = typer.Option(
        None,
        "--comm",
        "-c",
        help = "Filter by process name",
    ),
    tracer_type: TracerType = typer.Option(
        "all",
        "--type",
        "-t",
        help = "Event category filter",
    ),
    no_enrich: bool = typer.Option(
        False,
        "--no-enrich",
        help = "Disable /proc enrichment",
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help = "Also write events to file",
    ),
    detections_only: bool = typer.Option(
        False,
        "--detections",
        help = "Show only detection alerts",
    ),
    version: bool = typer.Option(
        False,
        "--version",
        callback = _version_callback,
        is_eager = True,
        help = "Show version",
    ),
) -> None:
    """
    Start the eBPF security tracer
    """
    check_privileges()
    check_kernel_version()

    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(errors = "backslashreplace")

    detector = DetectionEngine()
    renderer = create_renderer(format)
    file_renderer = _open_log(output) if output is not None else None

    def on_event(ctx: Any, data: Any, size: int) -> None:
        """
        Evaluate one record, then save and show it if it passes the filters
        """
        event = detector.evaluate(parse_raw_event(ctx, data, size))

        if not should_include(
                event,
                severity,
                pid,
                comm,
                tracer_type,
                detections_only,
        ):
            return

        if not no_enrich:
            event = enrich_event(event)

        if file_renderer is not None:
            file_renderer.render(event)

        renderer.render(event)

    status.print("[bold green]eBPF Security Tracer[/] "
                 f"v{VERSION}")
    status.print(
        f"Format: {format} | "
        f"Min severity: {severity} | "
        f"Type: {tracer_type}"
    )
    status.print("Press Ctrl+C to stop\n")

    loader = TracerLoader(tracer_type, on_event)

    try:
        try:
            loader.load()
            loader.poll()
        finally:
            if file_renderer is not None:
                file_renderer.close()
            if isinstance(renderer, TableRenderer):
                renderer.finalize()
            status.print("\n[bold red]Tracer stopped[/]")
    except BrokenPipeError:
        raise
    except OSError as error:
        sys.stderr.write(f"Error: {error}\n")
        raise typer.Exit(1) from error
