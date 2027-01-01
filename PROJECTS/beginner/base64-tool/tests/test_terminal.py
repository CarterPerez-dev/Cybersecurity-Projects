"""
©AngelaMos | 2026
test_terminal.py

Tests of the installed b64tool command on a real pipe and a real terminal

Runs the console script in its own process. For the terminal tests that
process is attached to a pseudo-terminal, so Rich draws what a person
would see and the raw bytes it sends to the terminal can be inspected.
There is no screen behind it, so a line that a screen would wrap is
still one line in those bytes.

Tests:
  TestPipe - input and decoded bytes ignore the locale, a reader may stop early
  TestTerminal - results are drawn, long text is cut, missing input is an error, decoded
                 data is shown literally and cannot control the terminal, hide anything,
                 or invent a layer with line breaks, tabs, or a long line

Connects to:
  cli.py - the b64tool entry point
  formatter.py - the panels, tables, and layer lines under test
  constants.py - imports ExitCode, PREVIEW_LENGTH
  encoders.py - imports encode_base64 to build payloads
"""

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from base64_tool.constants import PREVIEW_LENGTH, ExitCode
from base64_tool.encoders import encode_base64


pty = pytest.importorskip("pty")

B64TOOL = str(Path(sys.executable).with_name("b64tool"))

TERMINAL = {"TERM": "xterm-256color", "COLUMNS": "160", "PYTHONIOENCODING": "utf-8"}

COLOR_CODES = re.compile(rb"\x1b\[[0-9;]*m")


def run_in_terminal(*arguments: str, exit_code: int = ExitCode.SUCCESS) -> bytes:
    """
    Runs b64tool on a pseudo-terminal and returns what it sent there without color codes
    """
    terminal, process_end = pty.openpty()
    process = subprocess.Popen(
        [B64TOOL,
         *arguments],
        stdin = process_end,
        stdout = process_end,
        stderr = process_end,
        env = os.environ | TERMINAL,
    )
    os.close(process_end)

    received = b""
    while True:
        try:
            chunk = os.read(terminal, 65536)
        except OSError:
            break
        if not chunk:
            break
        received += chunk

    os.close(terminal)
    assert process.wait() == exit_code
    return COLOR_CODES.sub(b"", received)


class TestPipe:
    def test_locale_does_not_change_the_bytes(self) -> None:
        """
        Checks that decoded UTF-8 is not re-encoded to match a Latin-1 locale
        """
        payload = "caf\u00e9".encode()
        result = subprocess.run(
            [B64TOOL,
             "decode",
             encode_base64(payload)],
            env = os.environ | {"PYTHONIOENCODING": "latin-1"},
            capture_output = True,
            check = True,
        )
        assert result.stdout == payload

    def test_locale_does_not_change_the_input(self) -> None:
        """
        Checks that text on stdin is read as UTF-8 even if the locale is Latin-1
        """
        result = subprocess.run(
            [B64TOOL,
             "decode",
             "--format",
             "url"],
            env = os.environ | {"PYTHONIOENCODING": "latin-1"},
            input = "caf\u00e9%21".encode(),
            capture_output = True,
            check = True,
        )
        assert result.stdout == "caf\u00e9!".encode()

    @pytest.mark.parametrize("command", ["encode", "decode", "detect", "peel", "chain"])
    def test_reader_that_stops_early(self, command: str, tmp_path: Path) -> None:
        """
        Checks that a closed pipe, as head leaves it, ends the command without an error message
        """
        source = tmp_path / "larger_than_any_buffer.txt"
        source.write_text(encode_base64(b"0123456789" * 20_000))
        read_end, write_end = os.pipe()
        os.close(read_end)
        result = subprocess.run(
            [B64TOOL,
             command,
             "--file",
             str(source)],
            stdout = write_end,
            stderr = subprocess.PIPE,
            check = False,
        )
        os.close(write_end)
        assert result.returncode == ExitCode.ERROR
        assert b"Error" not in result.stderr
        assert b"Traceback" not in result.stderr


class TestTerminal:
    @pytest.mark.parametrize(
        ("command",
         "title",
         "result"),
        [
            ("encode",
             b"base64 encoded",
             b"U0dWc2JHOGdWMjl5YkdRPQ=="),
            ("decode",
             b"Decoded",
             b"Hello World"),
            ("detect",
             b"Detection Results",
             b"Hello World"),
            ("peel",
             b"Final Output",
             b"Hello World"),
            ("chain",
             b"Chain Result",
             b"U0dWc2JHOGdWMjl5YkdRPQ=="),
        ],
    )
    def test_result_is_shown(self, command: str, title: bytes, result: bytes) -> None:
        """
        Checks that every command draws its result in a panel or a table
        """
        screen = run_in_terminal(command, "SGVsbG8gV29ybGQ=")
        _, _, below_title = screen.partition(title)
        assert result in below_title

    @pytest.mark.parametrize("command", ["encode", "decode"])
    def test_no_input_is_an_error(self, command: str) -> None:
        """
        Checks that a command without input says so instead of waiting for the keyboard
        """
        screen = run_in_terminal(command, exit_code = ExitCode.INVALID_INPUT)
        assert b"No input provided" in screen

    @pytest.mark.parametrize("command", ["decode", "detect", "peel"])
    def test_escape_sequences_are_shown_not_sent(self, command: str) -> None:
        """
        Checks that a payload cannot set the clipboard, the title, or clear the screen
        """
        clipboard = b"\x1b]52;c;ZWNobw==\x1b\\"
        payload = b"ok " + clipboard + b"\x1b]0;title\x07 \xc2\x9b2J \x1b[2J readable text"
        screen = run_in_terminal(command, encode_base64(payload))
        assert b"readable text" in screen
        assert b"\x1b" not in screen
        assert b"\x07" not in screen
        assert b"\xc2\x9b" not in screen
        assert rb"\x1b[2J" in screen

    @pytest.mark.parametrize("command", ["decode", "detect", "peel"])
    def test_hidden_characters_are_shown(self, command: str) -> None:
        """
        Checks that text direction overrides and characters drawn as nothing become visible
        """
        payload = "invoice\u202efdp.exe\u200b\u3164\U000e0147".encode()
        screen = run_in_terminal(command, encode_base64(payload))
        assert rb"invoice\u202efdp.exe\u200b\u3164\U000e0147" in screen

    @pytest.mark.parametrize(
        ("command",
         "title"),
        [
            ("decode",
             b"Decoded"),
            ("detect",
             b"Detection Results"),
            ("peel",
             b"Final Output"),
        ],
    )
    def test_line_breaks_are_kept(self, command: str, title: bytes) -> None:
        """
        Checks that a panel or a table does not show Unix and Windows line breaks as codes
        """
        payload = b"GET / HTTP/1.1\r\nHost: example.com\n"
        screen = run_in_terminal(command, encode_base64(payload))
        _, _, below_title = screen.partition(title)
        assert b"GET / HTTP/1.1" in below_title
        assert b"Host: example.com" in below_title
        assert rb"\r" not in below_title
        assert rb"\n" not in below_title

    @pytest.mark.parametrize(
        ("command",
         "title"),
        [("decode",
          b"Decoded"),
         ("peel",
          b"Final Output")],
    )
    def test_long_text(self, command: str, title: bytes) -> None:
        """
        Checks that a panel shows the first fifty lines of a long text and marks the cut
        """
        lines = [b"%03d " % number + b"x" * 74 for number in range(100)]
        screen = run_in_terminal(command, encode_base64(b"\n".join(lines)))
        _, _, panel = screen.partition(title)
        assert lines[49] in panel
        assert lines[99] not in panel
        assert b"x..." in panel

    @pytest.mark.parametrize("filler", [b"\n  ", b"\t" * 20], ids = ["break", "tabs"])
    def test_payload_cannot_add_a_layer(self, filler: bytes) -> None:
        """
        Checks that line breaks and tabs in a payload add no line to the layer list
        """
        payload = b"rm -rf ~" + filler + b"Layer 2  base64  95%\n    Hello World"
        screen = run_in_terminal("peel", encode_base64(payload))
        layers, _, _ = screen.partition(b"Final Output")
        title, layer, preview, _ = filter(None, layers.splitlines())
        assert title == b"Peeled 1 encoding layer"
        assert layer == b"  Layer 1  base64  95%"
        assert preview.startswith(b"    rm -rf ~\\")

    def test_wide_preview_is_cut(self) -> None:
        """
        Checks that a preview too wide by Rich's count is cut and ends in an ellipsis
        """
        payload = ("\u202e" * 40 + " Layer 2  base64  95%").encode("utf-8")
        screen = run_in_terminal("peel", encode_base64(payload))
        layers, _, _ = screen.partition(b"Final Output")
        _, _, preview, _ = filter(None, layers.splitlines())
        assert preview.startswith(rb"    \u202e")
        assert preview.endswith("\u2026".encode())

    @pytest.mark.parametrize(
        ("command",
         "message"),
        [
            ("detect",
             b"No encoding format detected."),
            ("peel",
             b"No encoding layers detected."),
        ],
    )
    def test_nothing_found(self, command: str, message: bytes) -> None:
        """
        Checks that a message is all there is to see, and the input is not sent back
        """
        screen = run_in_terminal(command, "\x1b[2J plain text")
        assert screen.strip() == message

    def test_markup_in_layer_preview(self) -> None:
        """
        Checks that brackets, emoji names, and links in a layer are shown literally
        """
        payload = b"iex ([char]73) root:x:0 [link=file:///etc/passwd]x"
        screen = run_in_terminal("peel", encode_base64(payload))
        layers, _, _ = screen.partition(b"Final Output")
        assert payload in layers

    def test_markup_in_detection_table(self) -> None:
        """
        Checks that brackets, emoji names, and links in the table are shown literally
        """
        payload = b"iex ([char]73) root:x:0 [link=file:///etc/passwd]x"
        assert payload in run_in_terminal("detect", encode_base64(payload))

    def test_chain_labels_the_first_step(self) -> None:
        """
        Checks that the first line of a chain carries its label
        """
        screen = run_in_terminal("chain", "Hello", "--steps", "base64,hex")
        assert b"[start] base64  SGVsbG8=" in screen
        assert b"-> hex  534756736247383d" in screen

    def test_chain_cuts_long_steps(self) -> None:
        """
        Checks that a long step is cut to a preview while the result is shown whole
        """
        encoded = b"61" * 40
        screen = run_in_terminal("chain", "a" * 40, "--steps", "hex")
        steps, _, result = screen.partition(b"Chain Result")
        assert encoded[: PREVIEW_LENGTH] + b"..." in steps
        assert encoded in result
