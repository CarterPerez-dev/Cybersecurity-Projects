"""
©AngelaMos | 2026
formatter.py

Rich terminal output for all CLI commands

Handles all display logic for encoded strings, decoded bytes, detection tables, peel
layer summaries, and chain step results. The result goes to stdout, on a terminal as a
Rich panel or table and in a pipe as raw output. Everything else, such as layers,
scores, and errors, goes to stderr, so piped stdout stays machine-readable. The steps of
a chain are shown only on a terminal.

Decoded data is untrusted. It reaches the terminal only as a preview from utils.py,
wrapped in Text so that Rich does not read brackets in it as markup. In the layer list
of peel, which has no borders, a second line could be made to look like another layer.
A preview is cut there as if every character outside ASCII were two cells wide, because
Rich cannot know how wide a terminal draws it. Nor does Rich always know the width of
the terminal itself, so _open_console() finds it out. Tables fold every column to fit.

Key exports:
  print_encoded() - Displays an encoded string in a Rich panel or raw to stdout
  print_decoded() - Displays decoded bytes in a Rich panel or raw to stdout
  print_detection() - Renders a confidence table or one tab-separated line per format
  print_peel_result() - Renders each peel layer, then a final panel or the raw bytes
  print_chain_result() - Renders each encoding step and the final chain result
  print_score_breakdown() - Renders per-format score table for verbose mode
  print_error() - Renders an error message on stderr
  is_piped() - Returns True when stdout is not a TTY

Connects to:
  constants.py - imports EncodingFormat, thresholds, preview lengths, CUT_MARK, and the
                 widths of terminals and characters
  detector.py - imports DetectionResult
  peeler.py - imports PeelResult
  utils.py - imports safe_bytes_preview, truncate
  cli.py - imports every print_* function except print_score_breakdown
"""

import os
import sys
from bisect import bisect_right
from contextlib import suppress
from itertools import accumulate
from shutil import get_terminal_size

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from base64_tool.constants import (
    CONFIDENCE_THRESHOLD,
    CUT_MARK,
    DEFAULT_TERMINAL_WIDTH,
    EncodingFormat,
    MAX_CHAR_CELLS,
    OUTPUT_PREVIEW_LENGTH,
    PREVIEW_LENGTH,
)
from base64_tool.detector import DetectionResult
from base64_tool.peeler import PeelResult
from base64_tool.utils import safe_bytes_preview, truncate


def _open_console(*, is_stderr: bool) -> Console:
    """
    Opens a console that is as wide as COLUMNS says, but never wider than its terminal
    """
    console = Console(stderr = is_stderr)
    real_width = 0
    with suppress(OSError):
        real_width = os.get_terminal_size(console.file.fileno()).columns
    fallback = (real_width or DEFAULT_TERMINAL_WIDTH, console.height)
    width, height = get_terminal_size(fallback)
    console.size = (min(width, real_width or width), height)
    return console


stdout = _open_console(is_stderr = False)

stderr = _open_console(is_stderr = True)


def is_piped() -> bool:
    """
    Checks whether stdout is a pipe or a file and not a terminal
    """
    if sys.stdout is None:
        raise OSError("stdout is closed, so the result cannot be written")
    return not sys.stdout.isatty()


def write_raw(data: bytes) -> None:
    """
    Writes bytes to stdout exactly as they are
    """
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()


def print_error(error: Exception) -> None:
    """
    Prints an error message to stderr
    """
    stderr.print(Text.assemble(("Error:", "red"), f" {error}"))


def _print_instead_of_result(message: str) -> None:
    """
    Prints a message where a person looks for the result, but not into a pipe
    """
    console = stderr if is_piped() else stdout
    console.print(message)


def _escape_unencodable(preview: str, console: Console) -> str:
    """
    Replaces characters that the encoding of a console does not have with visible codes
    """
    return preview.encode(console.encoding, "backslashreplace").decode(console.encoding)


def _preview_for_box(data: bytes, length: int = PREVIEW_LENGTH) -> str:
    """
    Returns the beginning of data as it can be shown in a panel or a table on stdout
    """
    preview = safe_bytes_preview(data, length, multiline = True)
    return _escape_unencodable(preview, stdout)


def _fit(preview: str, width: int) -> str:
    """
    Cuts a preview that some terminal could draw wider than the given number of cells
    """
    ends = list(accumulate(1 if c.isascii() else MAX_CHAR_CELLS for c in preview))
    if bisect_right(ends, width) == len(preview):
        return preview
    return truncate(preview, bisect_right(ends, width - len(CUT_MARK)))


def print_encoded(result: str, fmt: EncodingFormat) -> None:
    """
    Shows encoded text in a panel, or writes only the text to a pipe
    """
    if is_piped():
        write_raw(result.encode("utf-8"))
        return
    panel = Panel(
        Text(result,
             style = "green"),
        title = f"[bold cyan]{fmt.value}[/bold cyan] encoded",
        border_style = "cyan",
    )
    stdout.print(panel)


def print_decoded(result: bytes) -> None:
    """
    Shows a preview of decoded data in a panel, or writes its exact bytes to a pipe
    """
    if is_piped():
        write_raw(result)
        return
    preview = _preview_for_box(result, OUTPUT_PREVIEW_LENGTH)
    panel = Panel(
        Text(preview,
             style = "green"),
        title = "[bold cyan]Decoded[/bold cyan]",
        border_style = "cyan",
    )
    stdout.print(panel)


def print_score_breakdown(
    scores: dict[EncodingFormat,
                 float],
) -> None:
    """
    Shows the score of every format in a table, highest first
    """
    table = Table(
        title = "Score Breakdown",
        show_header = True,
        header_style = "bold magenta",
    )
    table.add_column("Format", style = "cyan", overflow = "fold")
    table.add_column("Score", justify = "right", overflow = "fold")
    table.add_column("Status", overflow = "fold")

    sorted_scores = sorted(
        scores.items(),
        key = lambda x: x[1],
        reverse = True,
    )
    for fmt, score in sorted_scores:
        color = _confidence_color(score)
        if score >= CONFIDENCE_THRESHOLD:
            status = "[green]detected[/green]"
        elif score > 0:
            status = "[yellow]below threshold[/yellow]"
        else:
            status = "[dim]no match[/dim]"
        table.add_row(
            fmt.value,
            f"[{color}]{score:.0%}[/{color}]",
            status,
        )

    stderr.print(table)


def print_detection(
    results: list[DetectionResult],
    *,
    verbose_scores: dict[EncodingFormat,
                         float] | None = None,
) -> None:
    """
    Shows the detected formats in a table, or writes one line for each to a pipe
    """
    if verbose_scores is not None:
        print_score_breakdown(verbose_scores)
        stderr.print()

    if not results:
        _print_instead_of_result("[yellow]No encoding format detected.[/yellow]")
        return

    if is_piped():
        lines = [f"{r.format.value}\t{r.confidence:.2f}\n" for r in results]
        write_raw("".join(lines).encode("ascii"))
        return

    table = Table(
        title = "Detection Results",
        show_header = True,
        header_style = "bold magenta",
    )
    table.add_column("Format", style = "cyan", overflow = "fold")
    table.add_column(
        "Confidence",
        justify = "right",
        style = "green",
        overflow = "fold",
    )
    table.add_column("Decoded Preview", style = "dim", overflow = "fold")

    for result in results:
        confidence_str = f"{result.confidence:.0%}"
        preview = ""
        if result.decoded is not None:
            preview = _preview_for_box(result.decoded)
        table.add_row(
            result.format.value,
            confidence_str,
            Text(preview),
        )

    stdout.print(table)


def print_peel_result(
    result: PeelResult,
    *,
    verbose: bool = False,
) -> None:
    """
    Lists the layers that came off, then shows the final output or writes it to a pipe
    """
    if not result.success:
        _print_instead_of_result("[yellow]No encoding layers detected.[/yellow]")
        if is_piped():
            write_raw(result.final_output)
        return

    layer_count = len(result.layers)
    suffix = "s" if layer_count > 1 else ""
    stderr.print()
    stderr.print(
        f"[bold cyan]Peeled {layer_count} encoding "
        f"layer{suffix}[/bold cyan]"
    )
    stderr.print()

    indent = "    "
    for layer in result.layers:
        color = _confidence_color(layer.confidence)
        stderr.print(
            f"  [bold]Layer {layer.depth}[/bold]  "
            f"[cyan]{layer.format.value}[/cyan]  "
            f"[{color}]{layer.confidence:.0%}[/{color}]"
        )
        preview = _escape_unencodable(layer.decoded_preview, stderr)
        line = indent + _fit(preview, stderr.width - len(indent))
        stderr.print(Text(line, style = "dim"))

        if verbose and layer.all_scores:
            stderr.print()
            print_score_breakdown(dict(layer.all_scores))
            stderr.print()

    stderr.print()

    if result.unpeeled is not None:
        stderr.print(
            f"  [yellow]Not peeled:[/yellow] {result.unpeeled.format.value} "
            f"{result.unpeeled.confidence:.0%}. "
            "Run peel on the output to go further"
        )
        stderr.print()

    if is_piped():
        write_raw(result.final_output)
        return

    preview = _preview_for_box(result.final_output, OUTPUT_PREVIEW_LENGTH)
    panel = Panel(
        Text(preview,
             style = "bold green"),
        title = "[bold]Final Output[/bold]",
        border_style = "green",
        subtitle = (f"[dim]{layer_count} layer{suffix} peeled[/dim]"),
    )
    stdout.print(panel)


def print_chain_result(
    steps: list[tuple[EncodingFormat,
                      str]],
    final: str,
) -> None:
    """
    Shows every step of a chain and its result, or writes only the result to a pipe
    """
    if is_piped():
        write_raw(final.encode("utf-8"))
        return

    stderr.print()
    stderr.print("[bold cyan]Encoding Chain[/bold cyan]")
    stderr.print()

    for i, (fmt, intermediate) in enumerate(steps):
        line = Text("  [start] " if i == 0 else "    -> ")
        line.append(fmt.value, style = "cyan")
        line.append(f"  {truncate(intermediate)}", style = "dim")
        stderr.print(line)

    stderr.print()
    panel = Panel(
        Text(final,
             style = "green"),
        title = "[bold]Chain Result[/bold]",
        border_style = "cyan",
        subtitle = f"[dim]{len(steps)} steps[/dim]",
    )
    stdout.print(panel)


def _confidence_color(confidence: float) -> str:
    """
    Picks the color that a confidence is shown in
    """
    if confidence >= 0.9:
        return "green"
    if confidence >= 0.7:
        return "yellow"
    return "red"
