"""
©AngelaMos | 2026
test_cli.py

Integration tests for the encrypt, decrypt, and crack CLI commands

Tests each command's exit codes, output streams, key validation, and
file-based I/O using Typer's CliRunner. Only a pipe that closes early
needs a real subprocess. Output is compared exactly wherever the text
itself has to survive the trip through the terminal, a pipe, or a file.

Tests:
  encrypt command: basic output, spaces, key range, quiet output
  decrypt command: basic output, spaces, invalid key rejection, quiet output
  crack command: best match, --top, --all, low confidence, unusable input
  file I/O: reading from and writing to temp files, line endings
  standard input: piped text, empty TEXT, bytes outside UTF-8, no input at all
  standard output: order of label and text, no stdout at all
  closed pipe: no message when the reader stops early
  Windows streams: line endings, characters outside the code page
  text fidelity: brackets, control characters, and long lines
  errors: written to stderr only, bad keys reported before input is read
  help: input sources and key range
  documentation: the quick start commands print what the pages say

Connects to:
  main.py - invokes the Typer app under test
  utils.py - read_input() and write_output() called directly with replaced streams
  cipher.py - supplies the expected ciphertext
  README.md, learn/00-OVERVIEW.md - quick start commands and their output
"""

import io
import os
import re
import shlex
import subprocess
import sys
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from typer.testing import CliRunner

from caesar_cipher.cipher import CaesarCipher
from caesar_cipher.main import app
from caesar_cipher.utils import read_input, write_output


PROJECT_ROOT = Path(__file__).resolve().parents[1]
CLI = [sys.executable, "-m", "caesar_cipher.main"]

MESSAGE = "MEET ME AT THE OLD BRIDGE TONIGHT AND BRING THE LETTERS WITH YOU"
ENCRYPTED_MESSAGE = "PHHW PH DW WKH ROG EULGJH WRQLJKW DQG EULQJ WKH OHWWHUV ZLWK BRX"
TEXT_LONGER_THAN_A_PIPE = "\n".join(["HELLO WORLD"] * 10_000)

TERMINAL_STYLE = re.compile(r"\x1b\[[0-9;]*m")
TABLE_ROW = re.compile(r"^│ +\d+ │ +(\d+) │", re.MULTILINE)
DOCUMENTED_COMMAND = re.compile(r"^caesar-cipher (.+)\n(?:# (.+))?", re.MULTILINE)

FRAGILE_TEXTS = {
    "square brackets": "[info] arr[i] = arr[j]",
    "unmatched closing tag": "path [/etc/passwd] here",
    "emoji shortcode": ":heart: stays",
    "tab": "name\tvalue",
    "control characters": "a\rb\x07c\x0cd",
    "line longer than the terminal": "the quick brown fox jumps over the lazy dog " * 4,
    "word longer than the terminal": "A" * 100,
}

FILE_CONTENTS = {
    "windows line endings": "HELLO\r\nWORLD\r\n",
    "unix line endings": "HELLO\nWORLD\n",
    "characters outside the code page": "WÖRLD ПРИВЕТ\r\n",
}


class WindowsRunner(CliRunner):
    """
    Runs commands with stdin and stdout set up the way Python opens them on Windows
    """
    @contextmanager
    def isolation(self, *args: Any, **kwargs: Any) -> Generator[Any]:
        """
        Translate newlines in both directions and use a legacy code page
        """
        with super().isolation(*args, **kwargs) as streams:
            for stream, newline in ((sys.stdin, None), (sys.stdout, "\r\n")):
                assert isinstance(stream, io.TextIOWrapper)
                stream.reconfigure(
                    encoding = "cp1252",
                    errors = "surrogateescape",
                    newline = newline,
                )
            yield streams


runner = CliRunner()
windows_runner = WindowsRunner()


def unstyled(output: bytes) -> str:
    """
    Decode output exactly as written, minus the colors Rich adds on a terminal
    """
    return TERMINAL_STYLE.sub("", output.decode())


def listed_shifts(output: bytes) -> list[int]:
    """
    List the shift in each row of the crack table, best rank first
    """
    return [int(shift) for shift in TABLE_ROW.findall(unstyled(output))]


class TestEncryptCommand:
    def test_encrypt_basic(self) -> None:
        """
        Runs the encrypt command with key 3 and checks KHOOR appears in output
        """
        result = runner.invoke(app, ["encrypt", "HELLO", "--key", "3"])
        assert result.exit_code == 0
        assert "KHOOR" in result.stdout

    def test_encrypt_with_spaces(self) -> None:
        """
        Runs encrypt on a two-word phrase and checks both words shift correctly
        """
        result = runner.invoke(app, ["encrypt", "HELLO WORLD", "--key", "3"])
        assert result.exit_code == 0
        assert "KHOOR ZRUOG" in result.stdout

    def test_encrypt_accepts_every_key_the_cipher_accepts(self) -> None:
        """
        Runs encrypt with each key from -25 to 26 and compares with the class itself
        """
        for key in range(-25, 27):
            result = runner.invoke(app, ["encrypt", "HELLO", "-q", "--key", str(key)])
            assert result.exit_code == 0
            assert result.stdout == f"{CaesarCipher(key = key).encrypt('HELLO')}\n"

    @pytest.mark.parametrize("key", ["-26", "27"])
    def test_encrypt_invalid_key(self, key: str) -> None:
        """
        Runs encrypt just outside the key range and confirms exit code 1 and an error
        """
        result = runner.invoke(app, ["encrypt", "HELLO", "--key", key])
        error = unstyled(result.stderr_bytes)
        assert result.exit_code == 1
        assert error == f"Error: Key must be between -25 and 26, got {key}\n"

    def test_encrypt_quiet(self) -> None:
        """
        Runs encrypt with --quiet and confirms only the ciphertext is printed
        """
        result = runner.invoke(app, ["encrypt", "HELLO", "--quiet"])
        assert result.exit_code == 0
        assert result.stdout == "KHOOR\n"


class TestDecryptCommand:
    def test_decrypt_basic(self) -> None:
        """
        Runs the decrypt command with key 3 and checks HELLO appears in output
        """
        result = runner.invoke(app, ["decrypt", "KHOOR", "--key", "3"])
        assert result.exit_code == 0
        assert "HELLO" in result.stdout

    def test_decrypt_with_spaces(self) -> None:
        """
        Runs decrypt on a two-word ciphertext and checks the full plaintext is recovered
        """
        result = runner.invoke(app, ["decrypt", "KHOOR ZRUOG", "--key", "3"])
        assert result.exit_code == 0
        assert "HELLO WORLD" in result.stdout

    def test_decrypt_negative_key(self) -> None:
        """
        Runs decrypt with key -3 and confirms it undoes encryption with the same key
        """
        result = runner.invoke(app, ["decrypt", "EBIIL", "--key", "-3"])
        assert result.exit_code == 0
        assert "HELLO" in result.stdout

    def test_decrypt_invalid_key(self) -> None:
        """
        Runs decrypt with an out-of-range key and confirms exit code 1 and an error message
        """
        result = runner.invoke(app, ["decrypt", "KHOOR", "--key", "30"])
        assert result.exit_code == 1
        assert "Error" in result.stderr

    def test_decrypt_quiet(self) -> None:
        """
        Runs decrypt with --quiet and confirms only the plaintext is printed
        """
        result = runner.invoke(app, ["decrypt", "KHOOR", "--quiet"])
        assert result.exit_code == 0
        assert result.stdout == "HELLO\n"


class TestCrackCommand:
    def test_crack_basic(self) -> None:
        """
        Cracks a 52-letter message and confirms the output ends with its exact plaintext
        """
        result = runner.invoke(app, ["crack", ENCRYPTED_MESSAGE])
        output = unstyled(result.stdout_bytes)
        assert result.exit_code == 0
        assert output.endswith(f"\nBest match (Shift 3): {MESSAGE}\n")

    def test_crack_shows_five_candidates_by_default(self) -> None:
        """
        Runs crack without options and confirms five rows with the right shift on top
        """
        result = runner.invoke(app, ["crack", ENCRYPTED_MESSAGE])
        shifts = listed_shifts(result.stdout_bytes)
        assert len(shifts) == 5
        assert shifts[0] == 3

    @pytest.mark.parametrize("top", [1, 3, 12])
    def test_crack_with_top_option(self, top: int) -> None:
        """
        Runs crack with --top and confirms exactly that many rows are shown
        """
        result = runner.invoke(app, ["crack", ENCRYPTED_MESSAGE, "--top", str(top)])
        assert result.exit_code == 0
        assert len(listed_shifts(result.stdout_bytes)) == top

    @pytest.mark.parametrize("option", [["--all"], ["--top", "99"]])
    def test_crack_show_all(self, option: list[str]) -> None:
        """
        Runs crack with --all or a large --top and confirms every shift is listed once
        """
        result = runner.invoke(app, ["crack", ENCRYPTED_MESSAGE, *option])
        assert result.exit_code == 0
        assert sorted(listed_shifts(result.stdout_bytes)) == list(range(26))

    @pytest.mark.parametrize("top", ["0", "-1", "-5"])
    def test_crack_rejects_top_below_one(self, top: str) -> None:
        """
        Runs crack with a --top that selects no rows and confirms a usage error
        """
        result = runner.invoke(app, ["crack", ENCRYPTED_MESSAGE, "--top", top])
        assert result.exit_code == 2
        assert result.stdout == ""

    def test_crack_flags_text_too_short_to_trust(self) -> None:
        """
        Confirms the low confidence note appears at 49 letters and is gone at 50
        """
        short = runner.invoke(app, ["crack", "A " * 49])
        long = runner.invoke(app, ["crack", "A " * 50])
        assert "Low confidence" in unstyled(short.stdout_bytes)
        assert "Low confidence" not in unstyled(long.stdout_bytes)

    @pytest.mark.parametrize("option", [["--all"], ["--top", "26"]])
    def test_crack_suggests_all_only_while_rows_are_hidden(
        self,
        option: list[str]
    ) -> None:
        """
        Confirms the low confidence note drops its tip once every shift is listed
        """
        partial = runner.invoke(app, ["crack", "KHOOR", "--top", "25"])
        complete = runner.invoke(app, ["crack", "KHOOR", *option])
        assert "--all" in unstyled(partial.stdout_bytes)
        assert "Low confidence" in unstyled(complete.stdout_bytes)
        assert "--all" not in unstyled(complete.stdout_bytes)

    @pytest.mark.parametrize("text", ["", "12345", "ПРИВЕТ"], ids = ascii)
    def test_crack_rejects_text_without_letters_to_shift(self, text: str) -> None:
        """
        Confirms text that every shift leaves unchanged is an error, not a best match
        """
        result = runner.invoke(app, ["crack", text])
        assert result.exit_code == 1
        assert result.stdout == ""
        assert "no letters from A to Z" in unstyled(result.stderr_bytes)

    def test_crack_keeps_square_brackets(self) -> None:
        """
        Confirms bracketed words survive in both the table and the best match line
        """
        plaintext = f"[info] {MESSAGE} [/etc/passwd]"
        ciphertext = CaesarCipher(key = 3).encrypt(plaintext)
        result = runner.invoke(app, ["crack", ciphertext])
        table, _, best_match = unstyled(result.stdout_bytes).partition("Best match")
        assert "[info]" in table
        assert best_match == f" (Shift 3): {plaintext}\n"


class TestFileIO:
    def test_encrypt_from_file(self, tmp_path: Path) -> None:
        """
        Encrypts text read from a temp input file and checks the ciphertext in output
        """
        input_file = tmp_path / "input.txt"
        input_file.write_text("HELLO WORLD")

        result = runner.invoke(
            app,
            ["encrypt",
             "--input-file",
             str(input_file),
             "--key",
             "3"]
        )
        assert result.exit_code == 0
        assert "KHOOR ZRUOG" in result.stdout

    def test_encrypt_to_file(self, tmp_path: Path) -> None:
        """
        Encrypts to a temp file and confirms stdout names the file, not the ciphertext
        """
        output_file = tmp_path / "output.txt"

        result = runner.invoke(
            app,
            [
                "encrypt",
                "HELLO",
                "--key",
                "3",
                "--output-file",
                str(output_file),
            ],
        )
        assert result.exit_code == 0
        assert result.stdout == f"Output written to {output_file}\n"
        assert output_file.read_text() == "KHOOR"

    def test_decrypt_from_file(self, tmp_path: Path) -> None:
        """
        Decrypts text read from a temp input file and checks the plaintext in output
        """
        input_file = tmp_path / "input.txt"
        input_file.write_text("KHOOR")

        result = runner.invoke(
            app,
            ["decrypt",
             "--input-file",
             str(input_file),
             "--key",
             "3"]
        )
        assert result.exit_code == 0
        assert "HELLO" in result.stdout

    def test_decrypt_to_file(self, tmp_path: Path) -> None:
        """
        Decrypts to a temp file and confirms stdout names the file, not the plaintext
        """
        output_file = tmp_path / "output.txt"
        result = runner.invoke(app, ["decrypt", "KHOOR", "-o", str(output_file)])
        assert result.exit_code == 0
        assert result.stdout == f"Output written to {output_file}\n"
        assert output_file.read_text() == "HELLO"

    @pytest.mark.parametrize("command", ["encrypt", "decrypt"])
    def test_quiet_with_output_file_prints_nothing(
        self,
        command: str,
        tmp_path: Path
    ) -> None:
        """
        Confirms --quiet silences the status message when writing to a file
        """
        output_file = tmp_path / "output.txt"
        result = runner.invoke(app, [command, "HELLO", "-q", "-o", str(output_file)])
        assert result.exit_code == 0
        assert result.output == ""
        assert output_file.exists()

    def test_files_keep_their_line_endings(self, tmp_path: Path) -> None:
        """
        Encrypts and decrypts a file with mixed line endings and compares every byte
        """
        original = tmp_path / "original.txt"
        encrypted = tmp_path / "encrypted.txt"
        decrypted = tmp_path / "decrypted.txt"
        original.write_bytes("HELLO\r\nWÖRLD\rTAIL\n".encode())

        runner.invoke(app, ["encrypt", "-i", str(original), "-o", str(encrypted)])
        runner.invoke(app, ["decrypt", "-i", str(encrypted), "-o", str(decrypted)])

        assert encrypted.read_bytes() == "KHOOR\r\nZÖUOG\rWDLO\n".encode()
        assert decrypted.read_bytes() == original.read_bytes()


class TestStandardInput:
    def test_encrypt_reads_piped_text(self) -> None:
        """
        Pipes text into encrypt and confirms it is used when TEXT is left out
        """
        result = runner.invoke(app, ["encrypt"], input = "HELLO")
        assert result.exit_code == 0
        assert unstyled(result.stdout_bytes) == "Encrypted: KHOOR\n"

    def test_crack_reads_piped_text(self) -> None:
        """
        Pipes a message into crack and confirms the plaintext is recovered
        """
        result = runner.invoke(app, ["crack"], input = ENCRYPTED_MESSAGE)
        assert result.exit_code == 0
        assert MESSAGE in unstyled(result.stdout_bytes)

    def test_quiet_pipeline_returns_the_original_bytes(self) -> None:
        """
        Pipes lines through encrypt and decrypt and confirms no newline is added
        """
        encrypted = runner.invoke(app, ["encrypt", "-q"], input = "HELLO\nWORLD\n")
        decrypted = runner.invoke(app, ["decrypt", "-q"], input = encrypted.stdout)
        assert encrypted.stdout_bytes == b"KHOOR\nZRUOG\n"
        assert decrypted.stdout_bytes == b"HELLO\nWORLD\n"

    def test_empty_text_leaves_standard_input_alone(self) -> None:
        """
        Passes an empty TEXT with data waiting on stdin and confirms TEXT is used
        """
        result = runner.invoke(app, ["encrypt", "", "-q"], input = "HELLO")
        assert result.exit_code == 0
        assert result.stdout == "\n"

    def test_bytes_outside_utf8_are_an_error_on_a_strict_stream(self) -> None:
        """
        Pipes a byte that is not UTF-8 and confirms the error names it
        """
        result = runner.invoke(app, ["encrypt", "-q"], input = b"CAF\xc9\n")
        assert result.exit_code == 1
        assert result.stdout == ""
        assert "can't decode byte 0xc9" in unstyled(result.stderr_bytes)

    def test_no_input_on_a_terminal_is_an_error(
        self,
        monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """
        Confirms a terminal user who gives no text gets an error instead of a hang
        """
        monkeypatch.setattr(sys, "stdin", SimpleNamespace(isatty = lambda: True))
        with pytest.raises(ValueError, match = "No input provided"):
            read_input(None, None)


class TestStandardOutput:
    def test_text_does_not_overtake_a_buffered_label(
        self,
        monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """
        Prints a label, writes the text right after it, and confirms their order
        """
        written = io.BytesIO()
        monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(written))
        print("label", end = " ")
        write_output("KHOOR\n", None)
        assert written.getvalue() == b"label KHOOR\n"

    def test_missing_stdout_is_not_an_error(
        self,
        monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """
        Confirms a process started without a stdout finishes instead of crashing
        """
        monkeypatch.setattr(sys, "stdout", None)
        write_output("KHOOR", None)


@pytest.mark.skipif(
    sys.platform == "win32",
    reason = "Windows reports a closed pipe as an invalid argument",
)
class TestClosedPipe:
    @pytest.mark.parametrize(
        ("command",
         "label"),
        [
            ("encrypt",
             b"Encrypted:"),
            ("decrypt",
             b"Decrypted:"),
            ("crack",
             b"Best match"),
        ],
    )
    def test_reader_that_stops_early_causes_no_message(
        self,
        command: str,
        label: bytes,
        tmp_path: Path
    ) -> None:
        """
        Closes the pipe while the text is still being written, the way head does
        """
        input_file = tmp_path / "input.txt"
        input_file.write_text(TEXT_LONGER_THAN_A_PIPE)

        process = subprocess.Popen(
            [*CLI,
             command,
             "-i",
             str(input_file)],
            bufsize = 0,
            stdout = subprocess.PIPE,
            stderr = subprocess.PIPE,
        )
        with process:
            assert process.stdout and process.stderr
            next(line for line in process.stdout if label in line)
            process.stdout.close()
            error = process.stderr.read()

        assert error == b""
        assert process.returncode == 1

    @pytest.mark.parametrize("options", [["-q"], ["-o", os.devnull]])
    def test_reader_that_already_left_causes_no_message(
        self,
        options: list[str]
    ) -> None:
        """
        Prints one short line into a pipe that nobody reads anymore
        """
        read_end, write_end = os.pipe()
        os.close(read_end)
        result = subprocess.run(
            [*CLI,
             "encrypt",
             "HELLO",
             *options],
            stdout = write_end,
            stderr = subprocess.PIPE,
            check = False,
        )
        os.close(write_end)

        assert result.stderr == b""
        assert result.returncode == 1


class TestWindowsStreams:
    @pytest.mark.parametrize("text", FILE_CONTENTS.values(), ids = FILE_CONTENTS.keys())
    def test_pipeline_changes_nothing_but_the_letters(
        self,
        text: str,
        tmp_path: Path
    ) -> None:
        """
        Encrypts a file to stdout, pipes that into decrypt, and compares every byte
        """
        input_file = tmp_path / "input.txt"
        input_file.write_bytes(text.encode())

        encrypted = windows_runner.invoke(app, ["encrypt", "-q", "-i", str(input_file)])
        decrypted = windows_runner.invoke(
            app,
            ["decrypt",
             "-q"],
            input = encrypted.stdout_bytes
        )
        assert encrypted.stdout_bytes == CaesarCipher(key = 3).encrypt(text).encode()
        assert decrypted.stdout_bytes == text.encode()

    def test_added_newline_matches_the_platform(self) -> None:
        """
        Confirms text without a final newline ends in the same way as its other lines
        """
        result = windows_runner.invoke(app, ["encrypt", "HELLO\r\nWORLD"])
        assert unstyled(result.stdout_bytes) == "Encrypted: KHOOR\r\nZRUOG\r\n"

    def test_bytes_outside_utf8_pass_through(self) -> None:
        """
        Pipes text in a legacy code page and confirms its accented letter survives
        """
        result = windows_runner.invoke(app, ["encrypt", "-q"], input = b"CAF\xc9\r\n")
        assert result.stdout_bytes == b"FDI\xc9\r\n"


@pytest.mark.parametrize("text", FRAGILE_TEXTS.values(), ids = FRAGILE_TEXTS.keys())
class TestTextFidelity:
    def test_encrypt_prints_the_exact_ciphertext(self, text: str) -> None:
        """
        Confirms nothing in the ciphertext is interpreted, wrapped, or dropped
        """
        ciphertext = CaesarCipher(key = 3).encrypt(text)
        result = runner.invoke(app, ["encrypt", text, "--key", "3"])
        assert result.exit_code == 0
        assert unstyled(result.stdout_bytes) == f"Encrypted: {ciphertext}\n"

    def test_decrypt_prints_the_exact_plaintext(self, text: str) -> None:
        """
        Confirms nothing in the plaintext is interpreted, wrapped, or dropped
        """
        ciphertext = CaesarCipher(key = 3).encrypt(text)
        result = runner.invoke(app, ["decrypt", ciphertext, "--key", "3"])
        assert result.exit_code == 0
        assert unstyled(result.stdout_bytes) == f"Decrypted: {text}\n"


class TestErrors:
    @pytest.mark.parametrize("name", ["missing.txt", "[bold]missing.txt", "[/x].txt"])
    @pytest.mark.parametrize("command", ["encrypt", "decrypt", "crack"])
    def test_missing_file_is_reported_on_stderr_only(
        self,
        command: str,
        name: str,
        tmp_path: Path
    ) -> None:
        """
        Confirms the error names the file in full and leaves stdout empty
        """
        missing = tmp_path / name
        result = runner.invoke(app, [command, "-i", str(missing)])
        assert result.exit_code == 1
        assert result.stdout == ""
        assert str(missing) in unstyled(result.stderr_bytes)

    @pytest.mark.parametrize("command", ["encrypt", "decrypt"])
    def test_bad_key_is_reported_before_input_is_read(
        self,
        command: str,
        tmp_path: Path
    ) -> None:
        """
        Confirms a bad key fails at once instead of waiting for input it cannot use
        """
        missing = tmp_path / "missing.txt"
        result = runner.invoke(app, [command, "--key", "99", "-i", str(missing)])
        assert result.exit_code == 1
        assert "Key must be between" in unstyled(result.stderr_bytes)


class TestHelp:
    @pytest.mark.parametrize("command", ["encrypt", "decrypt", "crack"])
    def test_help_lists_every_way_to_pass_text(self, command: str) -> None:
        """
        Confirms --help mentions the input file and stdin next to the TEXT argument
        """
        result = runner.invoke(app, [command, "--help"], env = {"COLUMNS": "120"})
        assert result.exit_code == 0
        assert "(or use --input-file or stdin)" in unstyled(result.stdout_bytes)

    @pytest.mark.parametrize("command", ["encrypt", "decrypt"])
    def test_help_states_the_key_range(self, command: str) -> None:
        """
        Confirms --help shows the same key range the cipher enforces
        """
        result = runner.invoke(app, [command, "--help"], env = {"COLUMNS": "120"})
        assert "Shift key (-25 to 26)" in unstyled(result.stdout_bytes)


class TestDocumentedCommands:
    @pytest.mark.parametrize("page", ["README.md", "learn/00-OVERVIEW.md"])
    def test_quick_start_prints_what_the_page_says(self, page: str) -> None:
        """
        Runs each quick start command and compares its last line with the comment below
        """
        text = (PROJECT_ROOT / page).read_text(encoding = "utf-8")
        commands = DOCUMENTED_COMMAND.findall(text)
        assert commands
        for arguments, documented in commands:
            result = runner.invoke(app, shlex.split(arguments))
            assert unstyled(result.stdout_bytes).splitlines()[-1] == documented
