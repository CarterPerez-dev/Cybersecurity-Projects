"""
©AngelaMos | 2026
utils.py

Input/output helpers shared across CLI commands

Handles the three sources of input (positional argument, file, or stdin)
and routes output to either stdout or a file. Text is always read and
written as UTF-8 bytes, because Python's own text streams change line
endings on Windows and may use another encoding there, and read_text()
changes them on every system. stdout gains a final newline only when the
text does not already end with one.

Connects to:
  main.py - imports read_input, write_output
"""

import sys
from pathlib import Path


def read_input(text: str | None, input_file: Path | None) -> str:
    """
    Read input from text argument, file, or stdin
    """
    if text is not None:
        return text

    if input_file is not None:
        return input_file.read_bytes().decode("utf-8")

    if not sys.stdin.isatty():
        return sys.stdin.buffer.read().decode("utf-8", sys.stdin.errors or "strict")

    msg = "No input provided. Use TEXT argument, --input-file, or pipe to stdin"
    raise ValueError(msg)


def write_output(content: str, output_file: Path | None, quiet: bool = False) -> None:
    """
    Write output to file or stdout
    """
    if output_file is not None:
        output_file.write_bytes(content.encode("utf-8"))
        if not quiet:
            print(f"Output written to {output_file}", flush = True)
    elif sys.stdout is not None:
        sys.stdout.flush()
        sys.stdout.buffer.write(content.encode("utf-8", sys.stdout.errors or "strict"))
        print(end = "" if content.endswith("\n") else "\n", flush = True)
