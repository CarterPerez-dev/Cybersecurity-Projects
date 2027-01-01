"""
©AngelaMos | 2026
test_justfile.py

Tests that the encrypt, decrypt, and crack recipes pass text to the CLI untouched

Runs the real recipes through just and the shell. uv is pointed at the
environment the tests already run in and told not to sync it, so nothing
is installed, and Rich is told there is no terminal, so the output has
no color codes.

Tests:
  text containing shell syntax comes out exactly as the cipher produces it
  commands embedded in TEXT or KEY are never executed
  a negative KEY is not mistaken for an option
  the formatting recipes run yang, and the code passes its check

Connects to:
  Justfile - the recipes under test
  cipher.py - supplies the expected ciphertext
"""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from caesar_cipher.cipher import CaesarCipher


PROJECT_ROOT = Path(__file__).resolve().parents[1]

SHELL_TEXTS = {
    "shell syntax": "it's $5 or \"$HOME\" & `ls` $(ls); * ? \\n",
    "option name": "--help",
    "several lines": "first line\nsecond line",
}

pytestmark = pytest.mark.skipif(
    not (shutil.which("just") and shutil.which("uv")),
    reason = "the recipes need just and uv on PATH",
)


def run_recipe(*arguments: str) -> subprocess.CompletedProcess[str]:
    """
    Run a recipe from the project's Justfile inside the current environment
    """
    environment = os.environ | {
        "TTY_COMPATIBLE": "0",
        "UV_NO_SYNC": "1",
        "UV_PROJECT_ENVIRONMENT": sys.prefix,
    }
    return subprocess.run(
        ["just",
         *arguments],
        cwd = PROJECT_ROOT,
        env = environment,
        capture_output = True,
        check = False,
        text = True,
    )


@pytest.mark.parametrize("text", SHELL_TEXTS.values(), ids = SHELL_TEXTS.keys())
class TestTextReachesTheCli:
    def test_encrypt_recipe(self, text: str) -> None:
        """
        Confirms the encrypt recipe encrypts exactly the text it was given
        """
        result = run_recipe("encrypt", text, "3")
        assert result.stdout == f"Encrypted: {CaesarCipher(key = 3).encrypt(text)}\n"

    def test_decrypt_recipe(self, text: str) -> None:
        """
        Confirms the decrypt recipe decrypts exactly the text it was given
        """
        result = run_recipe("decrypt", CaesarCipher(key = 3).encrypt(text), "3")
        assert result.stdout == f"Decrypted: {text}\n"

    def test_crack_recipe(self, text: str) -> None:
        """
        Confirms the crack recipe tries exactly the text it was given
        """
        result = run_recipe("crack", text)
        _, _, best_match = result.stdout.partition("Best match (Shift ")
        shift, _, plaintext = best_match.partition("): ")
        assert plaintext == f"{CaesarCipher(key = int(shift)).decrypt(text)}\n"


class TestEmbeddedCommands:
    @pytest.mark.parametrize("recipe", ["encrypt", "decrypt", "crack"])
    def test_command_in_text_is_not_executed(self, recipe: str, tmp_path: Path) -> None:
        """
        Confirms commands hidden in TEXT are treated as text to shift
        """
        marker = tmp_path / "executed"
        text = f'KHOOR $(touch {marker}) `touch {marker}` "; touch {marker}; "'
        result = run_recipe(recipe, text)
        assert result.returncode == 0
        assert not marker.exists()

    @pytest.mark.parametrize("recipe", ["encrypt", "decrypt"])
    def test_command_in_key_is_not_executed(self, recipe: str, tmp_path: Path) -> None:
        """
        Confirms a command hidden in KEY is rejected as an invalid number
        """
        marker = tmp_path / "executed"
        result = run_recipe(recipe, "HELLO", f"3; touch {marker}")
        assert result.returncode != 0
        assert not marker.exists()


@pytest.mark.parametrize("recipe", ["format", "format-check"])
def test_formatting_goes_through_the_formatter_of_the_style_file(recipe: str) -> None:
    """
    Confirms both recipes call yang, whose settings are in .style.yang
    """
    planned = run_recipe("--dry-run", recipe)
    assert planned.stderr.strip().startswith("uv run yang "), planned.stderr


def test_the_formatter_finds_nothing_to_change_in_the_project() -> None:
    """
    Confirms the format-check recipe passes on the code as it is
    """
    result = run_recipe("format-check")
    assert (result.returncode, result.stdout) == (0, ""), result.stdout + result.stderr


def test_negative_key_is_not_an_option() -> None:
    """
    Confirms a KEY that starts with a dash reaches the cipher as a number
    """
    assert run_recipe("encrypt", "HELLO", "-3").stdout == "Encrypted: EBIIL\n"
    assert run_recipe("decrypt", "EBIIL", "-3").stdout == "Decrypted: HELLO\n"
