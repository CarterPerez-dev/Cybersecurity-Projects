"""
©AngelaMos | 2026
test_peeler.py

Tests for single-layer and multi-layer decoding in peeler.py

Verifies that peel() strips one encoding layer correctly, handles
stacked encodings (base64 over hex, double base64), reaches binary
payloads, stops at text it can already read, respects the max_depth
and threshold limits, and populates layer metadata accurately including
depth index, format, confidence, and preview strings.

Tests:
  TestSingleLayer - base64, hex, base32 single-layer peeling
  TestMultiLayer - base64+hex, base64url+hex, double-base64, double-URL, and double-hex
  TestBinaryPayload - long, percent-encoded, and wrapped layers over binary data, wrapped
                      layers with a full last line, empty lines, hex with separators
  TestReadableText - words, dates, keys, digests, fingerprints, and columns of them are
                     final, the format they could have is named
  TestMaxDepth - layers at and above the limit, a lower limit, limits that allow no layer
  TestThreshold - lower and higher limits than the default, formats that are ruled out
  TestPeelEdgeCases - plain text and names as input, empty string, layer metadata fields,
                      control characters and line breaks in previews

Connects to:
  peeler.py - imports peel
  detector.py - imports score_all_formats for the scores a layer records
  encoders.py - imports encode to construct layered test inputs, decode for a certificate
  constants.py - imports EncodingFormat, HEX_SEPARATORS, MAX_IDENTIFIER_LENGTH,
                 PEEL_MAX_DEPTH
  samples.py - imports CERTIFICATE_BODY, HEX_OVER_BASE64, sample_bytes, wrap_lines
"""

import hashlib

import pytest

from base64_tool.constants import (
    HEX_SEPARATORS,
    MAX_IDENTIFIER_LENGTH,
    PEEL_MAX_DEPTH,
    EncodingFormat,
)
from base64_tool.detector import score_all_formats
from base64_tool.encoders import decode, encode
from base64_tool.peeler import peel
from tests.samples import (
    CERTIFICATE_BODY,
    HEX_OVER_BASE64,
    sample_bytes,
    wrap_lines,
)


ALPHABET_FORMATS = [
    EncodingFormat.BASE64,
    EncodingFormat.BASE64URL,
    EncodingFormat.BASE32,
    EncodingFormat.HEX,
]

PNG_HEADER = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\4\0\0\0\3\0\x08\6\0\0\0"


def stack_base64(payload: bytes, layers: int) -> str:
    """
    Encodes a payload in the given number of base64 layers
    """
    for _ in range(layers):
        payload = encode(payload, EncodingFormat.BASE64).encode("utf-8")
    return payload.decode("utf-8")


def assert_left_alone(text: str, fmt: EncodingFormat) -> None:
    """
    Checks that a text under base64 is the final output and the format it has is named
    """
    result = peel(encode(text.encode("utf-8"), EncodingFormat.BASE64))
    assert result.final_output == text.encode("utf-8")
    assert result.unpeeled is not None
    assert result.unpeeled.format == fmt


class TestSingleLayer:
    def test_peel_base64(self) -> None:
        """
        Checks that a single base64 layer is peeled and the original bytes recovered
        """
        encoded = encode(b"Hello World", EncodingFormat.BASE64)
        result = peel(encoded)
        assert result.success is True
        assert len(result.layers) == 1
        assert result.layers[0].format == EncodingFormat.BASE64
        assert result.final_output == b"Hello World"

    def test_peel_hex(self) -> None:
        """
        Checks that a single hex layer is peeled and the original bytes recovered
        """
        encoded = encode(b"Hello World", EncodingFormat.HEX)
        result = peel(encoded)
        assert result.success is True
        assert [layer.format for layer in result.layers] == [EncodingFormat.HEX]
        assert result.final_output == b"Hello World"

    def test_peel_base32(self) -> None:
        """
        Checks that a single base32 layer is peeled and the original bytes recovered
        """
        encoded = encode(b"Hello World", EncodingFormat.BASE32)
        result = peel(encoded)
        assert result.success is True
        assert [layer.format for layer in result.layers] == [EncodingFormat.BASE32]
        assert result.final_output == b"Hello World"


class TestMultiLayer:
    def test_base64_then_hex(self) -> None:
        """
        Checks that two stacked layers (base64 inside hex) are both peeled
        """
        result = peel(HEX_OVER_BASE64)
        assert result.success is True
        first, second = result.layers
        assert (first.depth, first.format) == (1, EncodingFormat.HEX)
        assert (second.depth, second.format) == (2, EncodingFormat.BASE64)
        assert result.final_output == b"secret payload"

    def test_base64_double_encoded(self) -> None:
        """
        Checks that base64 applied twice is unwrapped through both layers
        """
        result = peel(stack_base64(b"double layer", 2))
        assert [layer.format for layer in result.layers] == [EncodingFormat.BASE64] * 2
        assert result.final_output == b"double layer"

    def test_url_double_encoded(self) -> None:
        """
        Checks that a double URL-encoded script tag is unwrapped through both layers
        """
        result = peel("%253Cscript%253Ealert(1)%253C/script%253E")
        assert [layer.format for layer in result.layers] == [EncodingFormat.URL] * 2
        assert result.final_output == b"<script>alert(1)</script>"

    def test_base64url_then_hex(self) -> None:
        """
        Checks that a short base64url layer without a lowercase letter is still unwrapped
        """
        step1 = encode(b"GET /?", EncodingFormat.BASE64URL)
        assert step1 == "R0VUIC8_"
        result = peel(encode(step1.encode("utf-8"), EncodingFormat.HEX))
        assert [layer.format for layer in result.layers] == [
            EncodingFormat.HEX,
            EncodingFormat.BASE64URL,
        ]
        assert result.final_output == b"GET /?"

    def test_hex_double_encoded(self) -> None:
        """
        Checks that hex applied twice, which leaves only digits, is unwrapped
        """
        step1 = encode(b"cat /etc/passwd", EncodingFormat.HEX)
        step2 = encode(step1.encode("utf-8"), EncodingFormat.HEX)
        assert step2.isdigit()
        result = peel(step2)
        assert [layer.format for layer in result.layers] == [EncodingFormat.HEX] * 2
        assert result.final_output == b"cat /etc/passwd"

    def test_decode_chain_example(self) -> None:
        """
        Checks that the sample of learn/04-CHALLENGES.md decodes to the steps shown there
        """
        first, second = peel("5347567362473873").layers
        assert first.format == EncodingFormat.HEX
        assert first.decoded_preview == "SGVsbG8s"
        assert second.format == EncodingFormat.BASE64
        assert second.decoded_preview == "Hello,"


class TestBinaryPayload:
    @pytest.mark.parametrize("outer", [*ALPHABET_FORMATS, EncodingFormat.URL])
    @pytest.mark.parametrize("inner", ALPHABET_FORMATS)
    def test_long_payload(self, inner: EncodingFormat, outer: EncodingFormat) -> None:
        """
        Checks that a payload too long to be a key or a digest is decoded to its bytes
        """
        payload = sample_bytes(120)
        step1 = encode(payload, inner)
        assert "=" not in step1
        assert peel(encode(step1.encode("utf-8"), outer)).final_output == payload

    def test_percent_encoded_payload(self) -> None:
        """
        Checks that percent sequences are enough to decode a short payload to its bytes
        """
        payload = sample_bytes(20)
        step1 = encode(payload, EncodingFormat.URL)
        assert len(step1) < MAX_IDENTIFIER_LENGTH
        step2 = encode(step1.encode("utf-8"), EncodingFormat.HEX)
        assert peel(step2).final_output == payload

    @pytest.mark.parametrize("line_end", ["", "\n"])
    @pytest.mark.parametrize(
        ("fmt",
         "width",
         "size"),
        [
            (EncodingFormat.BASE64,
             76,
             99),
            (EncodingFormat.BASE64,
             76,
             120),
            (EncodingFormat.BASE64,
             64,
             150),
            (EncodingFormat.BASE64,
             44,
             100),
            (EncodingFormat.BASE32,
             76,
             100),
            (EncodingFormat.HEX,
             60,
             100),
            (EncodingFormat.HEX,
             64,
             100),
        ],
    )
    def test_wrapped_payload(
        self,
        fmt: EncodingFormat,
        width: int,
        size: int,
        line_end: str,
    ) -> None:
        """
        Checks that lines of any width are one text if only the last one is shorter
        """
        payload = sample_bytes(size)
        step1 = wrap_lines(encode(payload, fmt), width) + line_end
        step2 = encode(step1.encode("utf-8"), EncodingFormat.BASE64)
        assert peel(step2).final_output == payload

    @pytest.mark.parametrize(
        ("fmt",
         "width",
         "size"),
        [
            (EncodingFormat.BASE64,
             60,
             134),
            (EncodingFormat.BASE64,
             64,
             142),
            (EncodingFormat.BASE64,
             64,
             383),
            (EncodingFormat.BASE64,
             70,
             104),
            (EncodingFormat.BASE64,
             72,
             161),
            (EncodingFormat.BASE64,
             76,
             113),
            (EncodingFormat.BASE64,
             80,
             179),
            (EncodingFormat.BASE64URL,
             64,
             143),
            (EncodingFormat.BASE32,
             64,
             119),
        ],
    )
    def test_padding_at_the_end_of_full_lines(
        self,
        fmt: EncodingFormat,
        width: int,
        size: int,
    ) -> None:
        """
        Checks that lines as long as tools make them are one text if the last is padded
        """
        payload = sample_bytes(size)
        step1 = wrap_lines(encode(payload, fmt), width)
        assert {len(line) for line in step1.splitlines()} == {width}
        assert step1.endswith("=")
        step2 = encode(step1.encode("utf-8"), EncodingFormat.BASE64)
        assert peel(step2).final_output == payload

    @pytest.mark.parametrize(
        ("fmt",
         "width",
         "size"),
        [
            (EncodingFormat.BASE64,
             60,
             360),
            (EncodingFormat.BASE64,
             64,
             384),
            (EncodingFormat.BASE64,
             70,
             420),
            (EncodingFormat.BASE64,
             72,
             432),
            (EncodingFormat.BASE64,
             76,
             456),
            (EncodingFormat.BASE64,
             80,
             480),
            (EncodingFormat.BASE64URL,
             64,
             384),
            (EncodingFormat.BASE32,
             76,
             380),
            (EncodingFormat.HEX,
             60,
             240),
            (EncodingFormat.HEX,
             76,
             304),
        ],
    )
    def test_file_header_in_full_lines(
        self,
        fmt: EncodingFormat,
        width: int,
        size: int,
    ) -> None:
        """
        Checks that one line with many zero bytes tells a file from a list of keys
        """
        payload = PNG_HEADER + sample_bytes(size - len(PNG_HEADER))
        step1 = wrap_lines(encode(payload, fmt), width)
        assert {len(line) for line in step1.splitlines()} == {width}
        step2 = encode(step1.encode("utf-8"), EncodingFormat.BASE64)
        assert peel(step2).final_output == payload

    @pytest.mark.parametrize(("zeros", "is_wrapped"), [(6, False), (8, True)])
    def test_zero_bytes_inside_a_line(self, zeros: int, is_wrapped: bool) -> None:
        """
        Checks that a line with eight zero bytes in the middle is no key, but six are fine
        """
        first, second = sample_bytes(20), sample_bytes(28 - zeros, 2)
        payload = sample_bytes(192) + first + bytes(zeros) + second + sample_bytes(96)
        step1 = wrap_lines(encode(payload, EncodingFormat.BASE64), 64)
        result = peel(encode(step1.encode("utf-8"), EncodingFormat.BASE64))
        assert result.final_output == (payload if is_wrapped else step1.encode("utf-8"))

    def test_certificate(self) -> None:
        """
        Checks that the body of a PEM file is decoded although its last line is full
        """
        assert {len(line) for line in CERTIFICATE_BODY.splitlines()} == {64}
        result = peel(encode(CERTIFICATE_BODY.encode("utf-8"), EncodingFormat.BASE64))
        assert result.final_output == decode(CERTIFICATE_BODY, EncodingFormat.BASE64)

    @pytest.mark.parametrize("shape", ["\n{}", "\n\n{}\n", "{}\n\n\n", " \n{}\n \n"])
    @pytest.mark.parametrize("fmt", ALPHABET_FORMATS)
    def test_empty_lines_around_a_layer(self, fmt: EncodingFormat, shape: str) -> None:
        """
        Checks that empty lines before and after an encoded text do not hide its format
        """
        step1 = shape.format(encode(b"Hello World", fmt))
        step2 = encode(step1.encode("utf-8"), EncodingFormat.BASE64)
        assert peel(step2).final_output == b"Hello World"

    @pytest.mark.parametrize("fmt", ALPHABET_FORMATS)
    def test_empty_lines_inside_a_layer(self, fmt: EncodingFormat) -> None:
        """
        Checks that a wrapped layer is one text even if every other line is empty
        """
        payload = sample_bytes(121)
        step1 = wrap_lines(encode(payload, fmt), 60).replace("\n", "\n\n")
        step2 = encode(step1.encode("utf-8"), EncodingFormat.BASE64)
        assert peel(step2).final_output == payload

    @pytest.mark.parametrize("separator", sorted(HEX_SEPARATORS))
    def test_hex_with_separators(self, separator: str) -> None:
        """
        Checks that hex with more digits than a digest is decoded, whatever separates them
        """
        payload = sample_bytes(MAX_IDENTIFIER_LENGTH // 2 + 1)
        step2 = encode(payload.hex(separator).encode("utf-8"), EncodingFormat.BASE64)
        assert peel(step2).final_output == payload


class TestReadableText:
    @pytest.mark.parametrize(
        "text",
        [
            "file",
            "instance",
            "password",
            "Password1234",
            "dragon77",
            "SUMMER22",
            "endTag",
            "dllName",
            "initOnce",
            "objectType",
            "The quick brown fox",
            "my_variable_name",
            "/home/Alice/Docs",
            "10.10.10.10",
            "2026-12-22",
            "53a6447b-cb7c-6158-baee-94f897acfecc",
            "aB3dE5fG7hJ9kL2m",
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "JBSWY3DPEHPK3PXP",
            "d41d8cd98f00b204e9800998ecf8427e",
            hashlib.sha512(b"admin").hexdigest(),
        ],
    )
    @pytest.mark.parametrize("fmt", [EncodingFormat.BASE64, EncodingFormat.HEX])
    def test_stops_at_text(self, text: str, fmt: EncodingFormat) -> None:
        """
        Checks that words, dates, keys, and digests are returned, not decoded further
        """
        result = peel(encode(text.encode("utf-8"), fmt))
        assert len(result.layers) == 1
        assert result.final_output == text.encode("utf-8")

    @pytest.mark.parametrize("line_end", ["", "\n", "\n\n"])
    @pytest.mark.parametrize("fmt", ALPHABET_FORMATS)
    @pytest.mark.parametrize("size", [16, 32, 48])
    def test_stops_at_key(self, size: int, fmt: EncodingFormat, line_end: str) -> None:
        """
        Checks that a key is returned as the text it is written in, with its format named
        """
        key = encode(sample_bytes(size), fmt) + line_end
        result = peel(encode(key.encode("utf-8"), EncodingFormat.BASE64))
        assert result.final_output == key.encode("utf-8")
        assert result.unpeeled is not None
        assert result.unpeeled.format == fmt

    @pytest.mark.parametrize("line_end", ["", "\n", "\n\n"])
    @pytest.mark.parametrize(
        ("fmt",
         "size",
         "count"),
        [
            (EncodingFormat.HEX,
             64,
             2),
            (EncodingFormat.HEX,
             64,
             8),
            (EncodingFormat.HEX,
             32,
             8),
            (EncodingFormat.HEX,
             16,
             8),
            (EncodingFormat.BASE64,
             48,
             8),
            (EncodingFormat.BASE64,
             48,
             1000),
            (EncodingFormat.BASE64URL,
             48,
             8),
            (EncodingFormat.BASE64,
             57,
             2),
            (EncodingFormat.BASE64,
             57,
             1000),
            (EncodingFormat.BASE64URL,
             57,
             8),
            (EncodingFormat.BASE32,
             40,
             8),
            (EncodingFormat.BASE64,
             24,
             8),
        ],
    )
    def test_stops_at_column_of_values(
        self,
        fmt: EncodingFormat,
        size: int,
        count: int,
        line_end: str,
    ) -> None:
        """
        Checks that a list of keys or digests, one per line, is not joined into one text
        """
        values = [encode(sample_bytes(size, seed), fmt) for seed in range(count)]
        data = ("\n".join(values) + line_end).encode("utf-8")
        result = peel(encode(data, EncodingFormat.BASE64))
        assert result.final_output == data
        assert result.unpeeled is not None
        assert result.unpeeled.format == fmt

    @pytest.mark.parametrize(
        ("fmt",
         "sizes"),
        [
            (EncodingFormat.HEX,
             range(10,
                   101)),
            (EncodingFormat.BASE64,
             range(12,
                   101,
                   3)),
            (EncodingFormat.BASE32,
             range(10,
                   101,
                   5)),
        ],
    )
    def test_stops_at_keys_of_any_size(self, fmt: EncodingFormat, sizes: range) -> None:
        """
        Checks that a list of random keys is left alone, whatever number of bytes they have
        """
        decoded = []
        for size in sizes:
            lines = [encode(sample_bytes(size, seed), fmt) for seed in range(8)]
            data = "\n".join(lines).encode("utf-8")
            if peel(encode(data, EncodingFormat.BASE64)).final_output != data:
                decoded.append(size)
        assert decoded == []

    @pytest.mark.parametrize(
        ("fmt",
         "size"),
        [
            (EncodingFormat.HEX,
             32),
            (EncodingFormat.HEX,
             38),
            (EncodingFormat.BASE64,
             45),
            (EncodingFormat.BASE64,
             48),
            (EncodingFormat.BASE64URL,
             57),
            (EncodingFormat.BASE32,
             40),
        ],
    )
    @pytest.mark.parametrize("zeros", [4, 12])
    def test_stops_at_leading_zeros(
        self,
        fmt: EncodingFormat,
        size: int,
        zeros: int,
    ) -> None:
        """
        Checks that a list of values that begin with zeros, like block hashes, is left alone
        """
        values = [bytes(zeros) + sample_bytes(size - zeros, seed) for seed in range(8)]
        assert_left_alone("\n".join(encode(value, fmt) for value in values), fmt)

    @pytest.mark.parametrize(
        ("fmt",
         "size"),
        [
            (EncodingFormat.HEX,
             38),
            (EncodingFormat.BASE64,
             45),
            (EncodingFormat.BASE64,
             48),
            (EncodingFormat.BASE64URL,
             57),
            (EncodingFormat.BASE32,
             40),
        ],
    )
    @pytest.mark.parametrize(
        ("start",
         "filler"),
        [
            (b"",
             b"\0"),
            (b"",
             b"\xff"),
            (b"",
             b"\xaa"),
            (b"\xc0",
             b"\0"),
            (b"\x02\x01\x01",
             b"\0"),
            (sample_bytes(20),
             b"\0"),
        ],
        ids = [
            "all zero",
            "all 0xFF",
            "test key",
            "BLS12-381 infinity",
            "small number",
            "short digest",
        ],
    )
    def test_stops_at_filled_values(
        self,
        fmt: EncodingFormat,
        size: int,
        start: bytes,
        filler: bytes,
    ) -> None:
        """
        Checks that a list of registers is left alone if some of them were never written
        """
        unused = start.ljust(size, filler)
        first, second, third = (sample_bytes(size, seed) for seed in range(3))
        values = [unused, first, second, unused, unused, third, unused]
        assert_left_alone("\n".join(encode(value, fmt) for value in values), fmt)

    @pytest.mark.parametrize(
        ("fmt",
         "size",
         "width"),
        [
            (EncodingFormat.BASE64URL,
             52,
             70),
            (EncodingFormat.BASE32,
             37,
             60),
            (EncodingFormat.BASE32,
             47,
             76),
        ],
    )
    def test_stops_at_unpadded_values(
        self,
        fmt: EncodingFormat,
        size: int,
        width: int,
    ) -> None:
        """
        Checks that each line is a value of its own even if it is no whole number of bytes
        """
        values = [bytes(12) + sample_bytes(size - 12, seed) for seed in range(20)]
        lines = [encode(value, fmt).rstrip("=") for value in values]
        assert {len(line) for line in lines} == {width}
        assert_left_alone("\n".join(lines), fmt)

    @pytest.mark.parametrize("sizes", [(33, 33, 33, 32), (72, 72, 72, 71)])
    def test_stops_at_values_of_different_size(self, sizes: tuple[int, ...]) -> None:
        """
        Checks that a list stays one if its last value is shorter and the only one padded
        """
        values = [sample_bytes(size, seed) for seed, size in enumerate(sizes)]
        lines = [encode(value, EncodingFormat.BASE64) for value in values]
        assert [line.endswith("=") for line in lines] == [False, False, False, True]
        assert len({len(line) for line in lines}) == 1
        assert_left_alone("\n".join(lines), EncodingFormat.BASE64)

    @pytest.mark.parametrize("last_size", [35, 40])
    def test_stops_at_grouped_keys_of_different_length(self, last_size: int) -> None:
        """
        Checks that keys in groups of eight are a list if one in the middle is longer
        """
        keys = [sample_bytes(size) for size in (40, 45, 40, last_size)]
        digits = [encode(key, EncodingFormat.BASE32) for key in keys]
        lines = [wrap_lines(text, 8).replace("\n", " ") for text in digits]
        assert_left_alone("\n".join(lines), EncodingFormat.BASE32)

    @pytest.mark.parametrize("width", [32, 64])
    def test_stops_at_lines_as_long_as_a_digest(self, width: int) -> None:
        """
        Checks that full lines of 32 or 64 hex digits count as digests, whatever is in them
        """
        payload = PNG_HEADER + sample_bytes(160 - len(PNG_HEADER))
        assert_left_alone(wrap_lines(payload.hex(), width), EncodingFormat.HEX)

    def test_stops_at_a_longer_last_line(self) -> None:
        """
        Checks that records with the same header are a list if the last one is longer
        """
        records = [PNG_HEADER + sample_bytes(size, size) for size in (1, 1, 1, 1, 9)]
        lines = [record.hex(" ") for record in records]
        assert_left_alone("\n".join(lines), EncodingFormat.HEX)

    def test_stops_at_fingerprints_of_different_length(self) -> None:
        """
        Checks that SHA-1 and SHA-256 fingerprints in turns are not joined into one text
        """
        lines = [sample_bytes(size).hex(":") for size in (20, 32, 20, 32)]
        assert_left_alone("\n".join(lines), EncodingFormat.HEX)

    @pytest.mark.parametrize("shortest", [15, 16])
    def test_a_line_shorter_than_a_digest_belongs_to_a_dump(
        self,
        shortest: int
    ) -> None:
        """
        Checks that lines of different length are one text if one cannot hold a digest
        """
        sizes = (20, shortest, 20, 20)
        chunks = [sample_bytes(size, seed) for seed, size in enumerate(sizes)]
        text = "\n".join(chunk.hex(" ") for chunk in chunks)
        result = peel(encode(text.encode("ascii"), EncodingFormat.BASE64))
        is_dump = shortest < 16
        assert result.final_output == (
            b"".join(chunks) if is_dump else text.encode("ascii")
        )

    @pytest.mark.parametrize("sizes", [(5, 16, 16, 16, 16, 3), (1, 4, 7, 2, 5, 3) * 5])
    def test_decodes_a_dump_that_begins_in_the_middle(
        self,
        sizes: tuple[int,
                     ...]
    ) -> None:
        """
        Checks that a hex dump with a short first line, or a list of opcodes, is decoded
        """
        chunks = [sample_bytes(size, seed) for seed, size in enumerate(sizes)]
        text = "\n".join(chunk.hex(" ") for chunk in chunks)
        layered = encode(text.encode("ascii"), EncodingFormat.BASE64)
        assert peel(layered).final_output == b"".join(chunks)

    @pytest.mark.parametrize(
        ("fmt",
         "size"),
        [
            (EncodingFormat.HEX,
             32),
            (EncodingFormat.BASE64,
             48),
            (EncodingFormat.BASE64,
             57),
        ],
    )
    def test_stops_at_a_repeated_value(self, fmt: EncodingFormat, size: int) -> None:
        """
        Checks that a list is left alone if the same key or digest is in it three times
        """
        for seed in range(200):
            value = encode(sample_bytes(size, seed), fmt)
            data = "\n".join([value] * 3).encode("utf-8")
            assert peel(encode(data, EncodingFormat.BASE64)).final_output == data

    @pytest.mark.parametrize("separator", sorted(HEX_SEPARATORS))
    @pytest.mark.parametrize("size", [20, 32, 48, 64])
    def test_stops_at_fingerprint(self, size: int, separator: str) -> None:
        """
        Checks that separators do not make a digest too long to be left alone
        """
        fingerprint = sample_bytes(size).hex(separator).encode("utf-8")
        result = peel(encode(fingerprint, EncodingFormat.BASE64))
        assert result.final_output == fingerprint
        assert result.unpeeled is not None
        assert result.unpeeled.format == EncodingFormat.HEX

    @pytest.mark.parametrize(("size", "count"), [(80, 1), (32, 4)])
    def test_stops_at_keys_in_groups(self, size: int, count: int) -> None:
        """
        Checks that the spaces between groups of four count neither for the length of a key
        nor for the width of a line
        """
        keys = []
        for seed in range(count):
            digits = encode(sample_bytes(size, seed), EncodingFormat.BASE32).rstrip("=")
            keys.append(wrap_lines(digits, 4).replace("\n", " "))
        data = "\n".join(keys).encode("utf-8")
        result = peel(encode(data, EncodingFormat.BASE64))
        assert result.final_output == data
        assert result.unpeeled is not None
        assert result.unpeeled.format == EncodingFormat.BASE32

    def test_reports_the_format_it_left(self) -> None:
        """
        Checks that a result names the format that the final text could still be
        """
        digest = b"d41d8cd98f00b204e9800998ecf8427e"
        result = peel(encode(digest, EncodingFormat.BASE64))
        assert result.unpeeled is not None
        assert result.unpeeled.format == EncodingFormat.HEX

    def test_reports_nothing_when_nothing_is_left(self) -> None:
        """
        Checks that a result peeled down to plain text names no further format
        """
        result = peel(encode(b"Hello World", EncodingFormat.BASE64))
        assert result.unpeeled is None

    def test_first_layer_may_be_binary(self) -> None:
        """
        Checks that a digest given as the input is decoded to its bytes, which ends the loop
        """
        result = peel("d41d8cd98f00b204e9800998ecf8427e")
        assert len(result.layers) == 1
        assert result.final_output.hex() == "d41d8cd98f00b204e9800998ecf8427e"
        assert result.unpeeled is None


class TestMaxDepth:
    def test_as_many_layers_as_the_limit(self) -> None:
        """
        Checks that a payload with exactly the default number of layers is recovered
        """
        result = peel(stack_base64(b"payload", PEEL_MAX_DEPTH))
        assert len(result.layers) == PEEL_MAX_DEPTH
        assert result.final_output == b"payload"
        assert result.unpeeled is None

    def test_more_layers_than_the_limit(self) -> None:
        """
        Checks that a result which is still encoded at the limit names the next format
        """
        result = peel(stack_base64(b"payload", PEEL_MAX_DEPTH + 1))
        assert len(result.layers) == PEEL_MAX_DEPTH
        assert result.final_output == stack_base64(b"payload", 1).encode("utf-8")
        assert result.unpeeled is not None
        assert result.unpeeled.format == EncodingFormat.BASE64
        assert result.unpeeled.decoded == b"payload"

    def test_lower_limit(self) -> None:
        """
        Checks that max_depth=1 leaves the second layer in place
        """
        result = peel(stack_base64(b"payload", 3), max_depth = 1)
        assert len(result.layers) == 1
        assert result.final_output == stack_base64(b"payload", 2).encode("utf-8")

    @pytest.mark.parametrize("max_depth", [0, -5])
    def test_limit_that_allows_no_layer(self, max_depth: int) -> None:
        """
        Checks that a limit below one returns the input and still names its format
        """
        encoded = stack_base64(b"payload", 1)
        result = peel(encoded, max_depth = max_depth)
        assert result.layers == ()
        assert result.final_output == encoded.encode("utf-8")
        assert result.unpeeled is not None
        assert result.unpeeled.format == EncodingFormat.BASE64


class TestThreshold:
    def test_lower_threshold(self) -> None:
        """
        Checks that a format too unlikely for the default is peeled when asked for
        """
        request = "GET /caf%E9 HTTP/1.1"
        assert score_all_formats(request)[EncodingFormat.URL] == 0.51
        assert peel(request).success is False
        assert peel(request, threshold = 0.52).success is False
        assert peel(request, threshold = 0.51).final_output == b"GET /caf\xe9 HTTP/1.1"

    def test_higher_threshold(self) -> None:
        """
        Checks that a format likely enough for the default can be refused
        """
        assert peel("hello%20world").final_output == b"hello world"
        assert peel("hello%20world", threshold = 0.9).success is False

    @pytest.mark.parametrize("text", ["2026-12-22", "ab", "The quick brown fox"])
    def test_threshold_of_zero(self, text: str) -> None:
        """
        Checks that a format its scorer ruled out is never peeled
        """
        assert set(score_all_formats(text).values()) == {0.0}
        assert peel(text, threshold = 0.0).success is False


class TestPeelEdgeCases:
    def test_plaintext_no_layers(self) -> None:
        """
        Checks that plain text with no encoding returns a failed peel with zero layers
        """
        result = peel("just plain text")
        assert result.success is False
        assert len(result.layers) == 0
        assert result.unpeeled is None

    @pytest.mark.parametrize("name", ["userName", "toBase64", "InvalidKey"])
    def test_name_is_left_alone(self, name: str) -> None:
        """
        Checks that a name in camelCase is the final output, not something to decode
        """
        result = peel(name)
        assert result.success is False
        assert result.final_output == name.encode("utf-8")

    def test_empty_string(self) -> None:
        """
        Checks that an empty string results in a failed peel
        """
        result = peel("")
        assert result.success is False

    def test_previews_have_no_control_characters(self) -> None:
        """
        Checks that both previews of a layer show control characters as visible codes
        """
        layer = peel("\x1b[2J%1b%5d0;title%07").layers[0]
        assert layer.encoded_preview == r"\x1b[2J%1b%5d0;title%07"
        assert layer.decoded_preview == r"\x1b[2J\x1b]0;title\x07"

    def test_previews_are_one_line(self) -> None:
        """
        Checks that both previews of a layer show line breaks and tabs as visible codes
        """
        request = encode(b"GET /\r\nHost:\texample.com\n", EncodingFormat.BASE64)
        layer = peel(wrap_lines(request, 20)).layers[0]
        assert layer.encoded_preview == rf"{request[:20]}\n{request[20:]}"
        assert layer.decoded_preview == r"GET /\r\nHost:\texample.com\n"

    def test_layer_metadata_populated(self) -> None:
        """
        Checks that a successful peel populates depth, confidence, and preview fields
        """
        layer = peel("dGVzdCBkYXRh").layers[0]
        assert layer.depth == 1
        assert layer.confidence == 0.95
        assert layer.encoded_preview == "dGVzdCBkYXRh"
        assert layer.decoded_preview == "test data"
        assert layer.all_scores == ()

    def test_layer_scores_populated_when_verbose(self) -> None:
        """
        Checks that a verbose peel records the scores of every format for each layer
        """
        first, second = peel(HEX_OVER_BASE64, verbose = True).layers
        assert dict(first.all_scores) == score_all_formats(HEX_OVER_BASE64)
        assert dict(second.all_scores) == score_all_formats("c2VjcmV0IHBheWxvYWQ=")
