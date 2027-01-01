"""
©AngelaMos | 2026
formatter.py

Rich terminal output for all CLI commands

Handles all display logic for encoded strings, decoded bytes,
detection tables, peel layer summaries, and chain step results.
Detects whether stdout is a TTY or a pipe and switches between
Rich-formatted panels and raw output. All Rich output goes to stderr
so piped stdout stays machine-readable.

Decoded data is untrusted. It reaches the terminal only as a preview from utils.py,
wrapped in Text so that Rich does not read brackets in it as markup. In the layer list
of peel, which has no borders, a second line could be made to look like another layer,
so Rich cuts a preview there instead of wrapping it. But terminals draw some characters,
like U+302E, wider than Rich counts them. A payload full of those still wraps, and can
fake a layer or write outside a panel. A pipe gets the exact bytes, without a preview.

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
  constants.py - imports CONFIDENCE_THRESHOLD, OUTPUT_PREVIEW_LENGTH, EncodingFormat
  detector.py - imports DetectionResult
  peeler.py - imports PeelResult
  utils.py - imports safe_bytes_preview, truncate
  cli.py - imports every print_* function except print_score_breakdown
"""

import sys

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from base64_tool.constants import (
    CONFIDENCE_THRESHOLD,
    EncodingFormat,
    OUTPUT_PREVIEW_LENGTH,
)
from base64_tool.detector import DetectionResult
from base64_tool.peeler import PeelResult
from base64_tool.utils import safe_bytes_preview, truncate


console = Console(stderr = True)


def is_piped() -> bool:
    """
    Checks whether stdout is a pipe or a file and not a terminal
    """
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
    console.print(Text.assemble(("Error:", "red"), f" {error}"))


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
    console.print(panel)


def print_decoded(result: bytes) -> None:
    """
    Shows a preview of decoded data in a panel, or writes its exact bytes to a pipe
    """
    if is_piped():
        write_raw(result)
        return
    preview = safe_bytes_preview(result, OUTPUT_PREVIEW_LENGTH, multiline = True)
    panel = Panel(
        Text(preview,
             style = "green"),
        title = "[bold cyan]Decoded[/bold cyan]",
        border_style = "cyan",
    )
    console.print(panel)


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
    table.add_column("Format", style = "cyan", min_width = 10)
    table.add_column(
        "Score",
        justify = "right",
        min_width = 8,
    )
    table.add_column("Status", min_width = 10)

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

    console.print(table)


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
        console.print()

    if not results:
        console.print("[yellow]No encoding format detected.[/yellow]")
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
    table.add_column("Format", style = "cyan", min_width = 10)
    table.add_column(
        "Confidence",
        justify = "right",
        style = "green",
        min_width = 12,
    )
    table.add_column("Decoded Preview", style = "dim")

    for result in results:
        confidence_str = f"{result.confidence:.0%}"
        preview = ""
        if result.decoded is not None:
            preview = safe_bytes_preview(result.decoded, multiline = True)
        table.add_row(
            result.format.value,
            confidence_str,
            Text(preview),
        )

    console.print(table)


def print_peel_result(
    result: PeelResult,
    *,
    verbose: bool = False,
) -> None:
    """
    Lists the layers that came off, then shows the final output or writes it to a pipe
    """
    if not result.success:
        console.print("[yellow]No encoding layers detected.[/yellow]")
        if is_piped():
            write_raw(result.final_output)
        return

    layer_count = len(result.layers)
    suffix = "s" if layer_count > 1 else ""
    console.print()
    console.print(
        f"[bold cyan]Peeled {layer_count} encoding "
        f"layer{suffix}[/bold cyan]"
    )
    console.print()

    for layer in result.layers:
        color = _confidence_color(layer.confidence)
        console.print(
            f"  [bold]Layer {layer.depth}[/bold]  "
            f"[cyan]{layer.format.value}[/cyan]  "
            f"[{color}]{layer.confidence:.0%}[/{color}]"
        )
        console.print(
            Text(f"    {layer.decoded_preview}",
                 style = "dim"),
            no_wrap = True,
            overflow = "ellipsis",
        )

        if verbose and layer.all_scores:
            console.print()
            print_score_breakdown(dict(layer.all_scores))
            console.print()

    console.print()

    if result.unpeeled is not None:
        console.print(
            f"  [yellow]Not peeled:[/yellow] {result.unpeeled.format.value} "
            f"{result.unpeeled.confidence:.0%}. "
            "Run peel on the output to go further"
        )
        console.print()

    if is_piped():
        write_raw(result.final_output)
        return

    preview = safe_bytes_preview(
        result.final_output,
        OUTPUT_PREVIEW_LENGTH,
        multiline = True,
    )
    panel = Panel(
        Text(preview,
             style = "bold green"),
        title = "[bold]Final Output[/bold]",
        border_style = "green",
        subtitle = (f"[dim]{layer_count} layer{suffix} peeled[/dim]"),
    )
    console.print(panel)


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

    console.print()
    console.print("[bold cyan]Encoding Chain[/bold cyan]")
    console.print()

    for i, (fmt, intermediate) in enumerate(steps):
        line = Text("  [start] " if i == 0 else "    -> ")
        line.append(fmt.value, style = "cyan")
        line.append(f"  {truncate(intermediate)}", style = "dim")
        console.print(line)

    console.print()
    panel = Panel(
        Text(final,
             style = "green"),
        title = "[bold]Chain Result[/bold]",
        border_style = "cyan",
        subtitle = f"[dim]{len(steps)} steps[/dim]",
    )
    console.print(panel)


def _confidence_color(confidence: float) -> str:
    """
    Picks the color that a confidence is shown in
    """
    if confidence >= 0.9:
        return "green"
    if confidence >= 0.7:
        return "yellow"
    return "red"
