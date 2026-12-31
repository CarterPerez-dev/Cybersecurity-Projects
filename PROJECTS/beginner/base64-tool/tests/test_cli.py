"""
©AngelaMos | 2026
test_cli.py

Integration tests for all five CLI commands via Typer's CliRunner

Invokes each CLI command end-to-end without spawning subprocesses and
verifies exit codes and exact output. Covers encode, decode, detect,
peel, and chain along with their options, the three input sources, the
--help and --version flags, and error paths (invalid format, bad input).
CliRunner's stdout is not a terminal, so these tests see what a pipe or a
redirect receives. test_terminal.py covers the rest.

Tests:
  TestEncodeCommand - base64, hex, base32, url, form, empty input, non-UTF-8 argument
  TestDecodeCommand - base64, base64url, hex, form, exact bytes, invalid text is an error,
                      but no text is invalid as url
  TestDetectCommand - base64, hex, output lines, no-match message, score breakdown
  TestPeelCommand - layers, exact bytes, no layers, format it left, depth, score breakdown
  TestInputSources - argument, file, and stdin are equal, carriage returns, text that is
                     not UTF-8, precedence, missing file
  TestErrorMessage - Rich tags in a path are only text
  TestChainCommand - single step, multiple steps, spelling of steps, unknown format and
                     missing steps are errors
  TestHelp - every command describes its argument
  TestVersionFlag - version string is all there is on stdout

Connects to:
  __init__.py - imports __version__
  cli.py - imports app (the Typer application under test)
  constants.py - imports PEEL_MAX_DEPTH, EncodingFormat, ExitCode
  encoders.py - imports encode to build encoded inputs
  samples.py - imports HEX_OVER_BASE64, JWT_PAYLOAD, sample_bytes
"""

import os
import re
from pathlib import Path

import pytest
from rich.text import Text
from typer.testing import CliRunner

from base64_tool import __version__
from base64_tool.cli import app
from base64_tool.constants import PEEL_MAX_DEPTH, EncodingFormat, ExitCode
from base64_tool.encoders import encode
from tests.samples import HEX_OVER_BASE64, JWT_PAYLOAD, sample_bytes


runner = CliRunner()

COMMANDS = ["encode", "decode", "detect", "peel", "chain"]

SCORE_ROW = re.compile(r"(\w+)\W+(\d+%)\W+(detected|below threshold|no match)")


def plain(output: str) -> str:
    """
    Removes the color codes that are written in CI and wherever FORCE_COLOR is set
    """
    return Text.from_ansi(output).plain


class TestEncodeCommand:
    def test_encode_base64(self) -> None:
        """
        Checks that the encode command outputs the correct base64 string and nothing else
        """
        result = runner.invoke(app, ["encode", "Hello World"])
        assert result.exit_code == 0
        assert result.stdout == "SGVsbG8gV29ybGQ="
        assert result.stderr == ""

    def test_encode_hex(self) -> None:
        """
        Checks that the encode command outputs the correct hex string with --format hex
        """
        result = runner.invoke(
            app,
            ["encode",
             "Hello",
             "--format",
             "hex"],
        )
        assert result.exit_code == 0
        assert result.stdout == "48656c6c6f"

    def test_encode_base32(self) -> None:
        """
        Checks that the encode command outputs the correct base32 string with --format base32
        """
        result = runner.invoke(
            app,
            ["encode",
             "Hello",
             "--format",
             "base32"],
        )
        assert result.exit_code == 0
        assert result.stdout == "JBSWY3DP"

    def test_encode_url(self) -> None:
        """
        Checks that the encode command percent-encodes special characters with --format url
        """
        result = runner.invoke(
            app,
            ["encode",
             "hello world&test",
             "--format",
             "url"],
        )
        assert result.exit_code == 0
        assert result.stdout == "hello%20world%26test"

    def test_encode_form(self) -> None:
        """
        Checks that --form turns spaces into plus signs and still escapes an ampersand
        """
        result = runner.invoke(
            app,
            ["encode",
             "hello world&test",
             "--format",
             "url",
             "--form"],
        )
        assert result.exit_code == 0
        assert result.stdout == "hello+world%26test"

    def test_form_changes_only_url(self) -> None:
        """
        Checks that --form has no effect on a format without a form variant
        """
        result = runner.invoke(app, ["encode", "a b", "--format", "hex", "--form"])
        assert result.exit_code == 0
        assert result.stdout == "612062"

    def test_encode_empty_string(self) -> None:
        """
        Checks that encoding an empty string succeeds without error
        """
        result = runner.invoke(app, ["encode", ""])
        assert result.exit_code == 0
        assert result.stdout == ""

    def test_encode_argument_that_is_not_utf8(self) -> None:
        """
        Checks that an argument is encoded byte for byte even when it is not UTF-8
        """
        result = runner.invoke(app, ["encode", os.fsdecode(b"\xff\xfe")])
        assert result.exit_code == 0
        assert result.stdout == "//4="


class TestDecodeCommand:
    def test_decode_base64(self) -> None:
        """
        Checks that the decode command outputs the text of a base64 string and nothing else
        """
        result = runner.invoke(
            app,
            ["decode",
             "SGVsbG8gV29ybGQ="],
        )
        assert result.exit_code == 0
        assert result.stdout == "Hello World"
        assert result.stderr == ""

    def test_decode_base64url(self) -> None:
        """
        Checks that --format base64url reads the claims of a JWT, which has no padding
        """
        result = runner.invoke(app, ["decode", JWT_PAYLOAD, "--format", "base64url"])
        assert result.exit_code == 0
        assert result.stdout == '{"sub":"1234567890","name":"John Doe","iat":1516239022}'

    def test_decode_hex(self) -> None:
        """
        Checks that the decode command recovers 'Hello' from a hex string
        """
        result = runner.invoke(
            app,
            ["decode",
             "48656c6c6f",
             "--format",
             "hex"],
        )
        assert result.exit_code == 0
        assert result.stdout == "Hello"

    def test_decode_form(self) -> None:
        """
        Checks that --form reads plus signs as spaces
        """
        result = runner.invoke(
            app,
            ["decode",
             "hello+world%26test",
             "--format",
             "url",
             "--form"],
        )
        assert result.exit_code == 0
        assert result.stdout == "hello world&test"

    def test_plus_without_form(self) -> None:
        """
        Checks that a plus sign is a space only if both --format url and --form are given
        """
        result = runner.invoke(app, ["decode", "a+b%21", "--format", "url"])
        assert result.stdout == "a+b!"
        result = runner.invoke(app, ["decode", "Pj4+", "--format", "base64", "--form"])
        assert result.stdout == ">>>"

    @pytest.mark.parametrize(
        ("data",
         "fmt"),
        [
            ("!!!invalid!!!",
             EncodingFormat.BASE64),
            ("Zg=",
             EncodingFormat.BASE64URL),
            ("MY=",
             EncodingFormat.BASE32),
            ("abc",
             EncodingFormat.HEX),
            ("0:1b:21:a:b:c",
             EncodingFormat.HEX),
        ],
    )
    def test_decode_invalid(self, data: str, fmt: EncodingFormat) -> None:
        """
        Checks that decoding invalid text is an error and leaves stdout empty
        """
        result = runner.invoke(app, ["decode", data, "--format", fmt])
        assert result.exit_code == ExitCode.ERROR
        assert "Error:" in plain(result.stderr)
        assert result.stdout == ""

    def test_decode_url_without_sequences(self) -> None:
        """
        Checks that percent signs that start no sequence are part of the text, not an error
        """
        result = runner.invoke(app, ["decode", "100% %zz", "--format", "url"])
        assert result.exit_code == 0
        assert result.stdout == "100% %zz"

    @pytest.mark.parametrize(
        "data",
        [
            "\n".join(map(str,
                          range(2000))).encode("utf-8"),
            bytes(range(256)),
        ],
        ids = ["long text",
               "binary"],
    )
    def test_decode_writes_exact_bytes(self, data: bytes) -> None:
        """
        Checks that redirected output is the decoded data, whole and unchanged
        """
        result = runner.invoke(
            app,
            ["decode"],
            input = encode(data,
                           EncodingFormat.BASE64),
        )
        assert result.exit_code == 0
        assert result.stdout_bytes == data


class TestDetectCommand:
    def test_detect_base64(self) -> None:
        """
        Checks that the detect command identifies base64 and prints nothing else
        """
        result = runner.invoke(
            app,
            ["detect",
             "SGVsbG8gV29ybGQ="],
        )
        assert result.exit_code == 0
        assert result.stdout == "base64\t0.95\n"
        assert result.stderr == ""

    def test_detect_hex(self) -> None:
        """
        Checks that the detect command identifies hex in its output
        """
        result = runner.invoke(
            app,
            ["detect",
             "48656c6c6f20576f726c64"],
        )
        assert result.exit_code == 0
        assert result.stdout == "hex\t0.80\n"

    def test_detect_no_match(self) -> None:
        """
        Checks that the detect command reports no encoding found for plain text
        """
        result = runner.invoke(
            app,
            ["detect",
             "just plain text"],
        )
        assert result.exit_code == 0
        assert "no encoding" in result.stderr.lower()
        assert result.stdout == ""

    def test_detect_writes_one_line_per_format(self) -> None:
        """
        Checks that redirected output names each format and its confidence, best first
        """
        data = encode(sample_bytes(14), EncodingFormat.BASE32)
        result = runner.invoke(app, ["detect", data])
        assert result.exit_code == 0
        assert result.stdout == "base32\t0.70\nbase64\t0.70\n"

    def test_detect_verbose(self) -> None:
        """
        Checks that --verbose rates every format on stderr, best first, but not on stdout
        """
        result = runner.invoke(app, ["detect", HEX_OVER_BASE64, "--verbose"])
        assert result.exit_code == 0
        first, second, *others = SCORE_ROW.findall(plain(result.stderr))
        assert first == ("hex", "80%", "detected")
        assert second == ("base64", "30%", "below threshold")
        assert len(others) == 3
        assert all(row[1 :] == ("0%", "no match") for row in others)
        assert result.stdout == "hex\t0.80\n"

    def test_detect_at_the_threshold(self) -> None:
        """
        Checks that a score of exactly 60% counts as detected, in the breakdown as well
        """
        result = runner.invoke(app, ["detect", "CAFE", "--verbose"])
        assert ("hex", "60%", "detected") in SCORE_ROW.findall(plain(result.stderr))
        assert result.stdout == "hex\t0.60\n"


class TestPeelCommand:
    def test_peel_single_layer(self) -> None:
        """
        Checks that stderr lists the one layer of a base64 string and stdout has the text
        """
        result = runner.invoke(
            app,
            ["peel",
             "SGVsbG8gV29ybGQ="],
        )
        assert result.exit_code == 0
        layers = plain(result.stderr).split("\n")
        assert [line for line in layers if line] == [
            "Peeled 1 encoding layer",
            "  Layer 1  base64  95%",
            "    Hello World",
        ]
        assert result.stdout == "Hello World"

    def test_peel_multiple_layers(self) -> None:
        """
        Checks that every layer is listed in the order in which it came off
        """
        result = runner.invoke(app, ["peel", HEX_OVER_BASE64])
        assert result.exit_code == 0
        layers = plain(result.stderr)
        assert "Peeled 2 encoding layers\n" in layers
        assert "Layer 1  hex  80%\n    c2VjcmV0IHBheWxvYWQ=\n" in layers
        assert "Layer 2  base64  95%\n    secret payload\n" in layers
        assert result.stdout == "secret payload"

    def test_peel_writes_exact_bytes(self) -> None:
        """
        Checks that a binary payload longer than any preview is written unchanged
        """
        payload = sample_bytes(5000)
        result = runner.invoke(
            app,
            ["peel"],
            input = encode(payload,
                           EncodingFormat.BASE64),
        )
        assert result.exit_code == 0
        assert result.stdout_bytes == payload

    def test_peel_without_layers_writes_input(self) -> None:
        """
        Checks that text with nothing to peel passes through to redirected output
        """
        result = runner.invoke(app, ["peel", "hello world"])
        assert result.exit_code == 0
        assert "no encoding" in result.stderr.lower()
        assert result.stdout == "hello world"

    def test_peel_names_the_format_it_left(self) -> None:
        """
        Checks that a digest is written as text and its format is named on stderr
        """
        digest = "d41d8cd98f00b204e9800998ecf8427e"
        result = runner.invoke(
            app,
            ["peel",
             encode(digest.encode("utf-8"),
                    EncodingFormat.BASE64)],
        )
        assert result.exit_code == 0
        assert "Not peeled: hex 65%" in plain(result.stderr)
        assert result.stdout == digest

    def test_peel_stops_at_max_depth(self) -> None:
        """
        Checks that --max-depth limits the layers and that peel can go on from there
        """
        result = runner.invoke(app, ["peel", HEX_OVER_BASE64, "--max-depth", "1"])
        assert result.exit_code == 0
        layers = plain(result.stderr)
        assert "Peeled 1 encoding layer\n" in layers
        assert "Not peeled: base64 95%. Run peel on the output" in layers
        assert result.stdout == "c2VjcmV0IHBheWxvYWQ="
        assert runner.invoke(app, ["peel", result.stdout]).stdout == "secret payload"

    def test_peel_default_depth(self) -> None:
        """
        Checks that peel takes off PEEL_MAX_DEPTH layers when --max-depth is not given
        """
        steps = ",".join(["base64"] * (PEEL_MAX_DEPTH + 1))
        encoded = runner.invoke(app, ["chain", "payload", "--steps", steps]).stdout
        result = runner.invoke(app, ["peel", encoded])
        assert f"Peeled {PEEL_MAX_DEPTH} encoding layers\n" in plain(result.stderr)
        assert result.stdout == "cGF5bG9hZA=="

    @pytest.mark.parametrize("depth", ["0", "-5"])
    def test_peel_rejects_depth_below_one(self, depth: str) -> None:
        """
        Checks that a limit that allows no layer is an error, not a result without layers
        """
        result = runner.invoke(app, ["peel", HEX_OVER_BASE64, "--max-depth", depth])
        assert result.exit_code == ExitCode.INVALID_INPUT
        assert "--max-depth" in plain(result.stderr)
        assert result.stdout == ""

    def test_peel_verbose(self) -> None:
        """
        Checks that --verbose rates every format at each layer
        """
        result = runner.invoke(app, ["peel", HEX_OVER_BASE64, "--verbose"])
        assert result.exit_code == 0
        _, layer_1, layer_2 = plain(result.stderr).split("  Layer ")
        assert ("hex", "80%", "detected") in SCORE_ROW.findall(layer_1)
        assert ("base64", "30%", "below threshold") in SCORE_ROW.findall(layer_1)
        assert ("base64", "95%", "detected") in SCORE_ROW.findall(layer_2)
        assert result.stdout == "secret payload"


class TestInputSources:
    @pytest.mark.parametrize("command", COMMANDS)
    def test_file_and_stdin_equal_argument(self, command: str, tmp_path: Path) -> None:
        """
        Checks that every command gives the same result for an argument, a file, and stdin
        """
        source = tmp_path / "input.txt"
        source.write_text(HEX_OVER_BASE64)
        options = ["--format", "hex"] if command == "decode" else []
        expected = runner.invoke(app, [command, *options, HEX_OVER_BASE64]).stdout
        assert expected
        from_file = runner.invoke(app, [command, *options, "--file", str(source)])
        assert from_file.stdout == expected
        from_stdin = runner.invoke(app, [command, *options], input = HEX_OVER_BASE64)
        assert from_stdin.stdout == expected

    def test_binary_file_and_stdin(self, tmp_path: Path) -> None:
        """
        Checks that encode reads bytes that are not text, down to a trailing line break
        """
        data = b"\xff\x00\n"
        source = tmp_path / "input.bin"
        source.write_bytes(data)
        assert runner.invoke(app, ["encode", "--file", str(source)]).stdout == "/wAK"
        assert runner.invoke(app, ["encode"], input = data).stdout == "/wAK"

    @pytest.mark.parametrize(
        "command",
        [["decode",
          "--format",
          "url"],
         ["peel"]],
        ids = ["decode",
               "peel"],
    )
    def test_carriage_returns(self, command: list[str], tmp_path: Path) -> None:
        """
        Checks that Windows line breaks in a file or on stdin are still there in the output
        """
        request = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\nid=1\rid=2"
        source = tmp_path / "request.txt"
        source.write_bytes(request)
        from_file = runner.invoke(app, [*command, "--file", str(source)])
        assert from_file.stdout_bytes == request
        from_stdin = runner.invoke(app, command, input = request)
        assert from_stdin.stdout_bytes == request

    @pytest.mark.parametrize("command", ["decode", "detect", "peel"])
    def test_text_that_is_not_utf8(self, command: str, tmp_path: Path) -> None:
        """
        Checks that text in another charset is the same error from every source
        """
        data = b"caf\xe9"
        source = tmp_path / "latin1.txt"
        source.write_bytes(data)
        from_argument = runner.invoke(app, [command, os.fsdecode(data)])
        from_file = runner.invoke(app, [command, "--file", str(source)])
        from_stdin = runner.invoke(app, [command], input = data)
        for result in (from_argument, from_file, from_stdin):
            assert result.exit_code == ExitCode.ERROR
            assert "can't decode byte 0xe9" in plain(result.stderr)
            assert result.stdout == ""

    def test_whitespace_around_encoded_text(self, tmp_path: Path) -> None:
        """
        Checks that the line break an editor or echo adds is not part of the decoded text
        """
        source = tmp_path / "input.txt"
        source.write_text("hello%20world\n")
        decode_url = ["decode", "--format", "url"]
        from_argument = runner.invoke(app, [*decode_url, " hello%20world "])
        assert from_argument.stdout == "hello world"
        from_file = runner.invoke(app, [*decode_url, "--file", str(source)])
        assert from_file.stdout == "hello world"
        from_stdin = runner.invoke(app, decode_url, input = "hello%20world\n")
        assert from_stdin.stdout == "hello world"

    @pytest.mark.parametrize(
        ("command",
         "output"),
        [("encode",
          "U0dWc2JHOD0="),
         ("decode",
          "Hello")],
    )
    def test_file_wins_over_argument(
        self,
        command: str,
        output: str,
        tmp_path: Path,
    ) -> None:
        """
        Checks that an argument is not used when --file is given as well
        """
        source = tmp_path / "input.txt"
        source.write_text("SGVsbG8=")
        result = runner.invoke(app, [command, "V29ybGQ=", "--file", str(source)])
        assert result.exit_code == 0
        assert result.stdout == output

    @pytest.mark.parametrize("command", COMMANDS)
    def test_missing_file(self, command: str, tmp_path: Path) -> None:
        """
        Checks that a file that does not exist is reported as invalid input
        """
        result = runner.invoke(app, [command, "--file", str(tmp_path / "missing")])
        assert result.exit_code == ExitCode.INVALID_INPUT
        assert "File not found" in plain(result.stderr)
        assert result.stdout == ""


class TestErrorMessage:
    @pytest.mark.parametrize("command", COMMANDS)
    def test_path_with_a_closing_tag(self, command: str, tmp_path: Path) -> None:
        """
        Checks that an error naming a path with a Rich closing tag is reported normally
        """
        directory = tmp_path / "[" / "b]"
        directory.mkdir(parents = True)
        result = runner.invoke(app, [command, "--file", str(directory)])
        assert isinstance(result.exception, SystemExit)
        assert result.exit_code == ExitCode.ERROR
        assert "Error:" in plain(result.stderr)


class TestChainCommand:
    def test_chain_single_step(self) -> None:
        """
        Checks that the chain command outputs the result of one base64 step and nothing else
        """
        result = runner.invoke(
            app,
            ["chain",
             "Hello",
             "--steps",
             "base64"],
        )
        assert result.exit_code == 0
        assert result.stdout == "SGVsbG8="
        assert result.stderr == ""

    @pytest.mark.parametrize("steps", ["base64,hex", " Base64 , HEX "])
    def test_chain_multiple_steps(self, steps: str) -> None:
        """
        Checks that steps are applied in sequence and may contain spaces and capitals
        """
        result = runner.invoke(app, ["chain", "Hi", "--steps", steps])
        assert result.exit_code == 0
        assert result.stdout == "53476b3d"

    def test_chain_invalid_format(self) -> None:
        """
        Checks that an unknown format name is an error that lists the valid ones
        """
        result = runner.invoke(
            app,
            ["chain",
             "test",
             "--steps",
             "fake"],
        )
        assert result.exit_code == ExitCode.INVALID_INPUT
        message = plain(result.stderr)
        assert "Unknown format 'fake'" in message
        assert all(fmt.value in message for fmt in EncodingFormat)

    @pytest.mark.parametrize("steps", ["", " "])
    def test_chain_without_steps(self, steps: str) -> None:
        """
        Checks that an empty list of steps is an error that says so
        """
        result = runner.invoke(app, ["chain", "test", "--steps", steps])
        assert result.exit_code == ExitCode.INVALID_INPUT
        assert "At least one step is required." in plain(result.stderr)
        assert result.stdout == ""


class TestHelp:
    @pytest.mark.parametrize(
        ("command",
         "description"),
        [
            ("encode",
             "Data to encode."),
            ("decode",
             "Data to decode."),
            ("detect",
             "Data to analyze."),
            ("peel",
             "Data to recursively decode."),
            ("chain",
             "Data to encode through chain."),
        ],
    )
    def test_argument_is_described(self, command: str, description: str) -> None:
        """
        Checks that --help of every command says what its argument is
        """
        result = runner.invoke(app, [command, "--help"])
        assert result.exit_code == 0
        assert description in plain(result.stdout)


class TestVersionFlag:
    def test_version_output(self) -> None:
        """
        Checks that --version prints the tool name and exits cleanly
        """
        result = runner.invoke(app, ["--version"])
        assert result.exit_code == 0
        assert result.stdout == f"b64tool v{__version__}\n"
