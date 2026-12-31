"""
©AngelaMos | 2026
main.py

CLI entry point with encrypt, decrypt, and crack commands via Typer

Wires together input reading, cipher operations, and terminal output for
three commands. The encrypt and decrypt commands take a key, 3 unless
given; crack tries all 26 shifts and displays the ranked results as a
table with the best match underneath.

Rich draws the labels and the table, but it reads square brackets as
markup and drops control characters, so the text itself is only ever
printed by write_output() or wrapped in Text, which keeps the brackets.

Errors go to stderr, except for a broken pipe. That only means a reader
such as head stopped early, so it is raised again for Typer, which ends
the command without a message.

Key exports:
  app - Typer application, registered as the caesar-cipher CLI entry point

Connects to:
  cipher.py - instantiates CaesarCipher to encrypt and decrypt, calls its static crack()
  analyzer.py - crack command uses FrequencyAnalyzer to count letters and rank candidates
  constants.py - imports MIN_KEY, MAX_KEY, MIN_RELIABLE_LETTERS, PREVIEW_LENGTH
  utils.py - imports read_input, write_output
"""

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from caesar_cipher.analyzer import FrequencyAnalyzer
from caesar_cipher.cipher import CaesarCipher
from caesar_cipher.constants import (
    MAX_KEY,
    MIN_KEY,
    MIN_RELIABLE_LETTERS,
    PREVIEW_LENGTH,
)
from caesar_cipher.utils import read_input, write_output


app = typer.Typer(
    name = "caesar-cipher",
    help = "Caesar cipher encryption, decryption, and brute-force cracking tool",
    no_args_is_help = True,
)
console = Console()
err_console = Console(stderr = True)


@app.command()
def encrypt(
    text: Annotated[
        str | None,
        typer.Argument(help = "Text to encrypt (or use --input-file or stdin)"),
    ] = None,
    key: Annotated[
        int,
        typer.Option("--key",
                     "-k",
                     help = f"Shift key ({MIN_KEY} to {MAX_KEY})")] = 3,
    input_file: Annotated[Path | None,
                          typer.Option("--input-file",
                                       "-i",
                                       help = "Input file path")] = None,
    output_file: Annotated[
        Path | None,
        typer.Option("--output-file",
                     "-o",
                     help = "Output file path")] = None,
    quiet: Annotated[bool,
                     typer.Option("--quiet",
                                  "-q",
                                  help = "Suppress output messages")] = False,
) -> None:
    """
    Encrypt text using Caesar cipher with specified shift key
    """
    try:
        cipher = CaesarCipher(key = key)
        plaintext = read_input(text, input_file)
        encrypted = cipher.encrypt(plaintext)

        if not quiet and output_file is None:
            console.print("[green]Encrypted:[/green]", end = " ")
        write_output(encrypted, output_file, quiet)

    except BrokenPipeError:
        raise
    except (ValueError, OSError) as e:
        err_console.print("[red]Error:[/red]", Text(str(e)), soft_wrap = True)
        raise typer.Exit(code = 1) from None


@app.command()
def decrypt(
    text: Annotated[
        str | None,
        typer.Argument(help = "Text to decrypt (or use --input-file or stdin)"),
    ] = None,
    key: Annotated[
        int,
        typer.Option("--key",
                     "-k",
                     help = f"Shift key ({MIN_KEY} to {MAX_KEY})")] = 3,
    input_file: Annotated[Path | None,
                          typer.Option("--input-file",
                                       "-i",
                                       help = "Input file path")] = None,
    output_file: Annotated[
        Path | None,
        typer.Option("--output-file",
                     "-o",
                     help = "Output file path")] = None,
    quiet: Annotated[bool,
                     typer.Option("--quiet",
                                  "-q",
                                  help = "Suppress output messages")] = False,
) -> None:
    """
    Decrypt text using Caesar cipher with specified shift key
    """
    try:
        cipher = CaesarCipher(key = key)
        ciphertext = read_input(text, input_file)
        decrypted = cipher.decrypt(ciphertext)

        if not quiet and output_file is None:
            console.print("[blue]Decrypted:[/blue]", end = " ")
        write_output(decrypted, output_file, quiet)

    except BrokenPipeError:
        raise
    except (ValueError, OSError) as e:
        err_console.print("[red]Error:[/red]", Text(str(e)), soft_wrap = True)
        raise typer.Exit(code = 1) from None


@app.command()
def crack(
    text: Annotated[
        str | None,
        typer.Argument(help = "Text to crack (or use --input-file or stdin)"),
    ] = None,
    input_file: Annotated[Path | None,
                          typer.Option("--input-file",
                                       "-i",
                                       help = "Input file path")] = None,
    top: Annotated[int,
                   typer.Option("--top",
                                "-t",
                                min = 1,
                                help = "Show top N candidates")] = 5,
    show_all: Annotated[
        bool,
        typer.Option("--all",
                     "-a",
                     help = "Show all 26 possible shifts")] = False,
) -> None:
    """
    Brute-force decrypt text by trying all shifts with frequency analysis ranking
    """
    try:
        ciphertext = read_input(text, input_file)
        analyzer = FrequencyAnalyzer()
        letter_count = analyzer.count_letters(ciphertext).total()

        if letter_count == 0:
            msg = "Nothing to crack. The text has no letters from A to Z"
            raise ValueError(msg)

        candidates = CaesarCipher.crack(ciphertext)
        ranked = analyzer.rank_candidates(candidates)

        table = Table(title = "Caesar Cipher Brute Force Results")
        table.add_column("Rank", style = "cyan", justify = "right")
        table.add_column("Shift", style = "magenta", justify = "right")
        table.add_column("Score", style = "yellow", justify = "right")
        table.add_column("Decrypted Text", style = "green")

        display_count = len(ranked) if show_all else min(top, len(ranked))

        for rank, (shift, text_result, score) in enumerate(ranked[: display_count], 1):
            preview = Text(text_result[: PREVIEW_LENGTH])
            table.add_row(str(rank), str(shift), f"{score:.2f}", preview)

        console.print(table)

        if letter_count < MIN_RELIABLE_LETTERS:
            tip = " Try --all." if display_count < len(ranked) else ""
            console.print(
                f"\n[yellow]Low confidence:[/yellow] under {MIN_RELIABLE_LETTERS} "
                f"letters, so the best match may be wrong.{tip}"
            )

        best_shift, best_text, _best_score = ranked[0]
        console.print(f"\n[bold]Best match (Shift {best_shift}):[/bold]", end = " ")
        write_output(best_text, None)

    except BrokenPipeError:
        raise
    except (ValueError, OSError) as e:
        err_console.print("[red]Error:[/red]", Text(str(e)), soft_wrap = True)
        raise typer.Exit(code = 1) from None


if __name__ == "__main__":
    app()
