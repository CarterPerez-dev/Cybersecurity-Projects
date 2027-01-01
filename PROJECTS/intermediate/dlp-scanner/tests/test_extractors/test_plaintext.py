"""
©AngelaMos | 2026
test_plaintext.py

Tests for encodings, binary data, and batches of lines

Hypothesis puts holes of NUL bytes in front of text in five encodings, like
the hole in a log that was cut, and the encoding still has to be found out.
Whole text files are scanned in test_file_coverage.py.

Tests:
  detect_encoding() - UTF-8, UTF-16, and UTF-32 without a byte-order mark
  looks_binary() - text with control characters, and binary numbers
  batch_lines() - size of a batch, and the lines before a failure

Connects to:
  plaintext.py - these functions and their limits
"""

import io
import string
from collections.abc import Iterator

import pytest
from hypothesis import given
from hypothesis import strategies as st

from dlp_scanner.extractors.plaintext import (
    CHUNK_MAX_CHARS,
    CHUNK_MAX_LINES,
    ENCODING_SAMPLE_BYTES,
    batch_lines,
    detect_encoding,
    looks_binary,
)


ENCODINGS = ["utf-8", "utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"]
WIDEST_CHARACTER = 4

words = st.text(string.ascii_letters + string.digits + " :=-\r\n", min_size = 8)
holes = st.integers(0, 2 * ENCODING_SAMPLE_BYTES // WIDEST_CHARACTER)


class TestEncoding:
    @given(st.lists(st.tuples(holes, words), min_size = 1), st.sampled_from(ENCODINGS))
    def test_holes_do_not_hide_the_encoding(
        self,
        pieces: list[tuple[int,
                           str]],
        encoding: str,
    ) -> None:
        content = b"".join(
            bytes(hole * WIDEST_CHARACTER) + text.encode(encoding)
            for hole, text in pieces
        )
        assert detect_encoding(io.BytesIO(content)) == encoding

    @given(st.lists(st.tuples(st.integers(0, 9000), words)), holes)
    def test_plain_text_stays_plain_beside_holes_of_any_length(
        self,
        pieces: list[tuple[int,
                           str]],
        end: int,
    ) -> None:
        content = b"".join(bytes(hole) + text.encode() for hole, text in pieces)
        assert detect_encoding(io.BytesIO(content + bytes(end))) == "utf-8"

    @pytest.mark.parametrize("letter", string.ascii_letters)
    def test_single_letter_at_the_end_of_a_hole(self, letter: str) -> None:
        for hole in range(ENCODING_SAMPLE_BYTES - 5, ENCODING_SAMPLE_BYTES + 5):
            content = bytes(hole) + letter.encode() * 100
            assert detect_encoding(io.BytesIO(content)) == "utf-8"

    @pytest.mark.parametrize("before", range(WIDEST_CHARACTER))
    def test_single_line_break_between_two_holes(self, before: int) -> None:
        hole = bytes(2 * ENCODING_SAMPLE_BYTES)
        content = bytes(before) + b"\n" + hole + b"ssn 456-78-9012\n"
        assert detect_encoding(io.BytesIO(content)) == "utf-8"

    @pytest.mark.parametrize("encoding", ENCODINGS[1 :])
    @pytest.mark.parametrize("character", ["\u4e00", "\u3000", "\u0100", "\u20ac"])
    def test_other_scripts_between_the_latin_letters(
        self,
        encoding: str,
        character: str,
    ) -> None:
        content = f"name {character}\u90ce{character * 3} ssn 456-78-9012\r\n"
        assert detect_encoding(io.BytesIO(content.encode(encoding))) == encoding

    def test_file_is_read_from_its_start_afterwards(self) -> None:
        file = io.BytesIO(bytes(3 * ENCODING_SAMPLE_BYTES) + b"text")
        detect_encoding(file)
        assert file.tell() == 0


class TestBinary:
    @pytest.mark.parametrize("encoding", ENCODINGS)
    def test_text_is_not_binary(self, encoding: str) -> None:
        assert not looks_binary("tab\tbell\a color\x1b[0m\r\n".encode(encoding))

    def test_text_with_a_hole_is_not_binary(self) -> None:
        assert not looks_binary(b"before" + bytes(50) + b"after\n")

    def test_control_characters_without_nul_bytes_can_separate_fields(self) -> None:
        assert not looks_binary(b"8=FIX.4.2\x019=178\x0135=8\x0149=BANK\x01")

    @pytest.mark.parametrize("low", [0, 1])
    def test_small_numbers_are_not_utf_16(self, low: int) -> None:
        numbers = b"".join(n.to_bytes(2, "little") for n in range(low, 200))
        assert looks_binary(numbers)


class TestBatches:
    def test_batch_ends_after_a_number_of_lines(self) -> None:
        sizes = [len(b) for b in batch_lines(["x"] * (2 * CHUNK_MAX_LINES + 1))]
        assert sizes == [CHUNK_MAX_LINES, CHUNK_MAX_LINES, 1]

    def test_long_lines_do_not_add_up(self) -> None:
        line = "x" * (CHUNK_MAX_CHARS // 2)
        assert [len(batch) for batch in batch_lines([line] * 5)] == [2, 2, 1]

    @pytest.mark.parametrize("count", [0, 1, CHUNK_MAX_LINES, CHUNK_MAX_LINES + 1])
    def test_lines_before_a_failure_are_passed_on(self, count: int) -> None:
        def lines() -> Iterator[str]:
            """
            Yield some lines and then fail
            """
            yield from map(str, range(count))
            raise ValueError("damaged")

        read: list[str] = []
        with pytest.raises(ValueError, match = "damaged"):
            for batch in batch_lines(lines()):
                assert batch
                read += batch
        assert read == list(map(str, range(count)))
