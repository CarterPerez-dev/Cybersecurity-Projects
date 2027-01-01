"""
©AngelaMos | 2026
test_terminal.py

Tests of the installed b64tool command on a real pipe and a real terminal

Runs the console script in its own process. For the terminal tests that
process is attached to a pseudo-terminal of a given width, so Rich draws
what a person would see and the raw bytes it sends to the terminal can be
inspected. Where it matters how a terminal breaks those bytes into lines,
screen.py draws them. Unless a test says otherwise, it is an xterm with
UTF-8, and COLUMNS is not set.

Tests:
  TestPipe - input and decoded bytes ignore the locale, a reader may stop early, a closed
             stdin is no input, a closed stdout is an error
  TestTerminal - results are drawn, long text is cut, missing input is an error, decoded
                 data is shown literally and cannot control the terminal or hide anything
  TestStreams - the result goes to stdout and everything else to stderr
  TestScreen - a payload cannot add a line to the layer list or leave its box, whatever
               the width of its characters, no character of Unicode breaks a box, tables
               are not cut on a narrow terminal, nor are long words in them
  TestEncoding - characters that a Latin-1 terminal lacks are codes and counted as such
  TestWidth - boxes and layer lines fit a dumb terminal and a wrong COLUMNS

Connects to:
  cli.py - the b64tool entry point
  formatter.py - the panels, tables, and layer lines under test, print_decoded() is called
                 directly to draw all of Unicode
  constants.py - imports DEFAULT_TERMINAL_WIDTH, ExitCode, OUTPUT_PREVIEW_LENGTH,
                 PREVIEW_LENGTH
  encoders.py - imports encode_base64 to build payloads
  screen.py - imports the screen model and two ways to measure a character
"""

import os
import re
import subprocess
import sys
from io import StringIO
from itertools import batched
from pathlib import Path
from string import ascii_letters
from typing import IO

import pytest
from rich.console import Console

from base64_tool import formatter
from base64_tool.constants import (
    DEFAULT_TERMINAL_WIDTH,
    OUTPUT_PREVIEW_LENGTH,
    PREVIEW_LENGTH,
    ExitCode,
)
from base64_tool.encoders import encode_base64
from tests.screen import double_cells, draw, widest_cells


pty = pytest.importorskip("pty")

termios = pytest.importorskip("termios")

B64TOOL = str(Path(sys.executable).with_name("b64tool"))

COLOR_CODES = re.compile(rb"\x1b\[[0-9;]*m")

LEFT_BORDERS = tuple("\u256d\u2502\u2570\u250f\u2503\u2521\u2514+|")

RIGHT_BORDERS = tuple("\u256e\u2502\u256f\u2513\u2503\u2529\u2518+|")

FILLERS = {
    "line break": "rm -rf ~\n",
    "tabs": "rm -rf ~" + "\t" * 9,
    "text direction": "\u202e" * 40,
    "tone marks": "\u302e" * 38,
    "vowel signs": "\u093e" * 50,
    "accents": "a\u0301" * 25,
    "hangul vowels": "\u1161" * 38,
    "skin tones": "\U0001f3fb" * 38,
    "flag letters": "\U0001f1e6 " * 25,
    "circled numbers": "\u3248" * 38,
    "khmer signs": "\u17d8" * 25,
    "latin letters": "\u00e9" * 38,
    "cyrillic letters": "\u0416" * 38,
    "ascii": "x" * 50,
}


@pytest.fixture(autouse = True)
def terminal_type(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    Describes the terminal to b64tool, whatever terminal the tests were started in
    """
    monkeypatch.setenv("TERM", "xterm-256color")
    monkeypatch.setenv("PYTHONIOENCODING", "utf-8")
    monkeypatch.delenv("COLUMNS", raising = False)


def known_environment() -> dict[str, str]:
    """
    Leaves out COLUMNS=80, which GNU readline sets for child processes only
    """
    return dict(os.environ)


def run_in_terminal(
    *arguments: str,
    columns: int = 160,
    stdout: IO[bytes] | None = None,
    stderr: IO[bytes] | None = None,
    exit_code: int = ExitCode.SUCCESS,
) -> bytes:
    """
    Runs b64tool on a pseudo-terminal and returns what it sent there without color codes
    """
    terminal, process_end = pty.openpty()
    termios.tcsetwinsize(process_end, (24, columns))
    process = subprocess.Popen(
        [B64TOOL,
         *arguments],
        stdin = process_end,
        stdout = process_end if stdout is None else stdout,
        stderr = process_end if stderr is None else stderr,
        env = known_environment(),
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


def assert_box_is_whole(sent: bytes, columns: int) -> None:
    """
    Checks that each line from the top of a box on has both borders and the same width
    """
    screen = [line for line in draw(sent, columns, widest_cells) if line]
    top = next(line for line in screen if line.startswith(LEFT_BORDERS))
    box = screen[screen.index(top):]
    assert all(line.startswith(LEFT_BORDERS) for line in box)
    assert all(line.endswith(RIGHT_BORDERS) for line in box)
    assert len({sum(map(widest_cells, line)) for line in box}) == 1


def read_table(sent: bytes, columns: int) -> list[str]:
    """
    Returns the text in each column of a table, header included and without any spaces
    """
    text_lines = [line for line in draw(sent, columns, widest_cells) if " " in line]
    rows = [re.split(r"[|\u2502\u2503]", line)[1 :-1] for line in text_lines]
    cells = zip(*filter(None, rows), strict = True)
    return ["".join("".join(column).split()) for column in cells]


def assert_one_layer(sent: bytes, columns: int) -> None:
    """
    Checks that a layer list is a title, one layer, and one line with its preview
    """
    for cells in (widest_cells, double_cells):
        title, layer, preview = filter(None, draw(sent, columns, cells))
        assert title == "Peeled 1 encoding layer"
        assert layer.startswith("  Layer 1  base64  ")
        assert preview.startswith("    ")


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

    @pytest.mark.parametrize("command", ["encode", "decode"])
    def test_closed_stdin_is_no_input(self, command: str) -> None:
        """
        Checks that a command without an argument says so if there is no stdin at all
        """
        result = subprocess.run(
            ["sh",
             "-c",
             '"$0" "$1" <&-',
             B64TOOL,
             command],
            capture_output = True,
            check = False,
        )
        assert result.returncode == ExitCode.INVALID_INPUT
        assert b"No input provided" in COLOR_CODES.sub(b"", result.stderr)

    @pytest.mark.parametrize("command", ["encode", "decode", "detect", "peel", "chain"])
    def test_closed_stdout_is_an_error(self, command: str) -> None:
        """
        Checks that a result with nowhere to go is an error that says why
        """
        result = subprocess.run(
            ["sh",
             "-c",
             '"$0" "$1" SGVsbG8gV29ybGQ= >&-',
             B64TOOL,
             command],
            stderr = subprocess.PIPE,
            check = False,
        )
        assert result.returncode == ExitCode.ERROR
        assert b"Error: stdout is closed" in COLOR_CODES.sub(b"", result.stderr)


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

    @pytest.mark.parametrize("command", ["decode", "detect", "peel"])
    @pytest.mark.parametrize(
        "text",
        [
            "[/b] hi there",
            "[INST] hi [/INST]",
            "str.split(/[/]/)",
            "iex ([char]73) root:x:0 [link=file:///etc/passwd]x",
        ],
    )
    def test_markup_is_only_text(self, command: str, text: str) -> None:
        """
        Checks that a box shows brackets, emoji names, and links as they are in the data
        """
        sent = run_in_terminal(command, encode_base64(text.encode("utf-8")))
        screen = draw(sent, 160, widest_cells)
        assert any(line.startswith(LEFT_BORDERS) and text in line for line in screen)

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


class TestStreams:
    @pytest.mark.parametrize(
        ("command",
         "text",
         "shown",
         "elsewhere"),
        [
            ("encode",
             "Hello World",
             b"SGVsbG8gV29ybGQ=",
             None),
            ("decode",
             "SGVsbG8gV29ybGQ=",
             b"Hello World",
             None),
            ("detect",
             "SGVsbG8gV29ybGQ=",
             b"Hello World",
             None),
            ("detect",
             "Hello World",
             b"No encoding format detected.",
             None),
            ("peel",
             "SGVsbG8gV29ybGQ=",
             b"Hello World",
             b"  Layer 1  base64  95%"),
            ("peel",
             "Hello World",
             b"No encoding layers detected.",
             None),
            ("chain",
             "Hello World",
             b"SGVsbG8gV29ybGQ=",
             b"[start] base64  SGVsbG8"),
        ],
    )
    def test_terminal_shows_the_result_without_stderr(
        self,
        command: str,
        text: str,
        shown: bytes,
        elsewhere: bytes | None,
        tmp_path: Path,
    ) -> None:
        """
        Checks that a redirected stderr takes away how a result came about, not the result
        """
        redirected = tmp_path / "stderr"
        with redirected.open("wb") as stderr:
            screen = run_in_terminal(command, text, stderr = stderr)
        messages = COLOR_CODES.sub(b"", redirected.read_bytes())
        assert shown in screen
        if elsewhere is None:
            assert messages == b""
        else:
            assert elsewhere in messages
            assert elsewhere not in screen


class TestScreen:
    @pytest.mark.parametrize("filler", FILLERS.values(), ids = list(FILLERS))
    def test_payload_cannot_add_a_layer(self, filler: str) -> None:
        """
        Checks that a preview is one line of the layer list on any terminal
        """
        payload = f"{filler}  Layer 2  base64  95%\n    Hello World".encode()
        sent = run_in_terminal("peel", encode_base64(payload), columns = 54)
        layers, _, _ = sent.partition("\u256d".encode())
        assert_one_layer(layers, 54)

    @pytest.mark.parametrize(
        ("text",
         "columns",
         "shown"),
        [
            ("caf\u00e9 \u0416 \u4e16\u754c",
             17,
             "caf\u00e9 \u0416 \u4e16\u754c"),
            ("caf\u00e9 \u0416 \u4e16\u754c",
             16,
             "caf\u00e9 \u0416 ..."),
            ("Hello World",
             15,
             "Hello World"),
            ("Hello World",
             14,
             "Hello W..."),
        ],
    )
    def test_preview_is_cut_if_it_may_not_fit(
        self,
        text: str,
        columns: int,
        shown: str,
    ) -> None:
        """
        Checks that a preview is whole if there is room for it, and marked if it is cut
        """
        sent = run_in_terminal(
            "peel",
            encode_base64(text.encode("utf-8")),
            columns = columns,
        )
        assert f"    {shown}\r\n".encode() in sent

    @pytest.mark.parametrize("command", ["decode", "detect", "peel"])
    @pytest.mark.parametrize("name", ["tone marks", "vowel signs", "flag letters"])
    def test_payload_stays_in_its_box(self, command: str, name: str) -> None:
        """
        Checks that every line of a panel or a table has both borders and the same width
        """
        payload = f"report\n{FILLERS[name]}No encoding layers detected.".encode()
        sent = run_in_terminal(command, encode_base64(payload), columns = 80)
        assert_box_is_whole(sent, 80)

    def test_older_unicode_version(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """
        Checks that no box breaks and nothing is hidden if Rich is told to use old tables
        """
        monkeypatch.setenv("UNICODE_VERSION", "9.0.0")
        payload = "\U0001f9d0" * 38 + "\u180fNo encoding layers detected."
        sent = run_in_terminal("decode", encode_base64(payload.encode()), columns = 80)
        assert_box_is_whole(sent, 80)
        assert rb"\u180f" in sent

    def test_no_character_breaks_a_box(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """
        Checks that a panel keeps its borders for every printable character of Unicode
        """
        sent = StringIO()
        terminal = Console(file = sent, width = 80, color_system = None)
        monkeypatch.setattr(formatter, "stdout", terminal)
        monkeypatch.setattr(formatter, "is_piped", lambda: False)
        printable = filter(str.isprintable, map(chr, range(sys.maxunicode + 1)))
        for characters in batched(printable, OUTPUT_PREVIEW_LENGTH, strict = False):
            formatter.print_decoded("".join(characters).encode("utf-8"))
        box = sent.getvalue().splitlines()
        assert {sum(map(widest_cells, line)) for line in box} == {80}

    @pytest.mark.parametrize("columns", [80, 36, 20])
    @pytest.mark.parametrize("encoding", ["utf-8", "latin-1"])
    def test_long_word_in_a_table(
        self,
        encoding: str,
        columns: int,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """
        Checks that a preview wider than its column goes on in the next line of the table
        """
        monkeypatch.setenv("PYTHONIOENCODING", encoding)
        payload = (ascii_letters * 2)[: PREVIEW_LENGTH + 1].encode()
        sent = run_in_terminal("detect", encode_base64(payload), columns = columns)
        _, _, preview = read_table(sent, columns)
        assert preview.endswith(f"{payload[:-1].decode()}...")
        assert_box_is_whole(sent, columns)

    @pytest.mark.parametrize("columns", [36, 20])
    @pytest.mark.parametrize("encoding", ["utf-8", "latin-1"])
    def test_scores_on_a_narrow_terminal(
        self,
        encoding: str,
        columns: int,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
    ) -> None:
        """
        Checks that the scores of --verbose lose neither a border nor a letter
        """
        monkeypatch.setenv("PYTHONIOENCODING", encoding)
        arguments = ("detect", "--verbose", "SGVsbG8gV29ybGQ=")
        with (tmp_path / "formats").open("wb") as stdout:
            sent = run_in_terminal(*arguments, columns = columns, stdout = stdout)
        formats, scores, statuses = read_table(sent, columns)
        assert formats.endswith("base64hexbase32base64urlurl")
        assert scores.endswith("95%0%0%0%0%")
        assert statuses.endswith("detected" + "nomatch" * 4)
        assert_box_is_whole(sent, columns)


class TestEncoding:
    @pytest.mark.parametrize("command", ["decode", "detect", "peel"])
    def test_characters_the_terminal_lacks(
        self,
        command: str,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """
        Checks that a box shows characters as codes only if a Latin-1 terminal lacks them
        """
        monkeypatch.setenv("PYTHONIOENCODING", "latin-1")
        payload = "caf\u00e9 5 \u20ac \u201cquoted\u201d \u4e16".encode()
        sent = run_in_terminal(command, encode_base64(payload), columns = 80)
        screen = sent.decode("latin-1")
        assert "caf\u00e9 5 \\u20ac \\u201cquoted\\u201d \\u4e16" in screen
        assert_box_is_whole(screen.encode("utf-8"), 80)

    def test_codes_cannot_add_a_layer(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
    ) -> None:
        """
        Checks that a preview is cut where its codes do not fit, not where the text would
        """
        monkeypatch.setenv("PYTHONIOENCODING", "latin-1")
        filler = "\u4e16" * 7 + "." * 8
        payload = encode_base64(f"{filler}  Layer 2  base64  95%".encode())
        with (tmp_path / "payload").open("wb") as stdout:
            layers = run_in_terminal("peel", payload, columns = 54, stdout = stdout)
        assert_one_layer(layers, 54)


class TestWidth:
    @pytest.mark.parametrize(
        ("terminal",
         "real_width",
         "columns",
         "box_width"),
        [
            ("xterm",
             54,
             "",
             54),
            ("xterm",
             54,
             "40",
             40),
            ("xterm",
             54,
             "160",
             54),
            ("xterm",
             54,
             "0",
             54),
            ("xterm",
             0,
             "0",
             DEFAULT_TERMINAL_WIDTH),
            ("dumb",
             54,
             "",
             54),
            ("dumb",
             0,
             "54",
             54),
        ],
    )
    def test_box_fits_the_terminal(
        self,
        terminal: str,
        real_width: int,
        columns: str,
        box_width: int,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """
        Checks that a panel is as wide as COLUMNS says, but never wider than the terminal
        """
        monkeypatch.setenv("TERM", terminal)
        monkeypatch.setenv("COLUMNS", columns)
        sent = run_in_terminal("decode", "SGVsbG8gV29ybGQ=", columns = real_width)
        box = filter(None, draw(sent, 160, widest_cells))
        assert {sum(map(widest_cells, line)) for line in box} == {box_width}

    @pytest.mark.parametrize(
        ("name",
         "value"),
        [("TERM",
          "dumb"),
         ("COLUMNS",
          "160")],
    )
    def test_payload_cannot_add_a_layer_next_to_a_pipe(
        self,
        name: str,
        value: str,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
    ) -> None:
        """
        Checks that a preview is cut at the real width even if stdout is not the terminal
        """
        monkeypatch.setenv(name, value)
        payload = encode_base64(b"x" * 50 + b"  Layer 2  base64  95%")
        with (tmp_path / "payload").open("wb") as stdout:
            layers = run_in_terminal("peel", payload, columns = 54, stdout = stdout)
        assert_one_layer(layers, 54)

    def test_preview_next_to_a_pipe_is_whole(self, tmp_path: Path) -> None:
        """
        Checks that a preview is not cut at 80 columns if the terminal has more of them
        """
        preview = "\u00e9" * PREVIEW_LENGTH
        payload = encode_base64(preview.encode("utf-8"))
        with (tmp_path / "payload").open("wb") as stdout:
            layers = run_in_terminal("peel", payload, columns = 160, stdout = stdout)
        assert f"    {preview}\r\n".encode() in layers
