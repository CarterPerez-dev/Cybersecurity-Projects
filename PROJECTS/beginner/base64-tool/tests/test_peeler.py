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
  TestBinaryPayload - long, padded, percent-encoded, and wrapped layers over binary data
  TestReadableText - words, dates, keys, and digests are final, unpeeled format is named
  TestMaxDepth - layers at and above the limit, a lower limit, limits that allow no layer
  TestThreshold - lower and higher limits than the default, formats that are ruled out
  TestPeelEdgeCases - plain text input, empty string, layer metadata fields,
                      control characters and line breaks in previews

Connects to:
  peeler.py - imports peel
  detector.py - imports score_all_formats for the scores a layer records
  encoders.py - imports encode to construct layered test inputs
  constants.py - imports EncodingFormat, MAX_IDENTIFIER_LENGTH, PEEL_MAX_DEPTH
  samples.py - imports HEX_OVER_BASE64, sample_bytes, wrap_lines
"""

import hashlib

import pytest

from base64_tool.constants import (
    MAX_IDENTIFIER_LENGTH,
    PEEL_MAX_DEPTH,
    EncodingFormat,
)
from base64_tool.detector import score_all_formats
from base64_tool.encoders import encode
from base64_tool.peeler import peel
from tests.samples import HEX_OVER_BASE64, sample_bytes, wrap_lines


ALPHABET_FORMATS = [
    EncodingFormat.BASE64,
    EncodingFormat.BASE64URL,
    EncodingFormat.BASE32,
    EncodingFormat.HEX,
]


def stack_base64(payload: bytes, layers: int) -> str:
    """
    Encodes a payload in the given number of base64 layers
    """
    for _ in range(layers):
        payload = encode(payload, EncodingFormat.BASE64).encode("utf-8")
    return payload.decode("utf-8")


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

    @pytest.mark.parametrize("line_end", ["", "\n"])
    def test_padded_payload(self, line_end: str) -> None:
        """
        Checks that padding is enough to decode a short payload, also before a line break
        """
        payload = sample_bytes(32)
        step1 = encode(payload, EncodingFormat.BASE64)
        assert step1.endswith("=")
        step2 = encode((step1 + line_end).encode("utf-8"), EncodingFormat.HEX)
        assert peel(step2).final_output == payload

    def test_percent_encoded_payload(self) -> None:
        """
        Checks that percent sequences are enough to decode a short payload to its bytes
        """
        payload = sample_bytes(20)
        step1 = encode(payload, EncodingFormat.URL)
        assert len(step1) < MAX_IDENTIFIER_LENGTH
        step2 = encode(step1.encode("utf-8"), EncodingFormat.HEX)
        assert peel(step2).final_output == payload

    @pytest.mark.parametrize("size", [99, 120])
    def test_wrapped_payload(self, size: int) -> None:
        """
        Checks that two or more lines of a wrapped inner layer count as one long string
        """
        payload = sample_bytes(size)
        step1 = wrap_lines(encode(payload, EncodingFormat.BASE64), 76)
        assert "=" not in step1
        step2 = encode(step1.encode("utf-8"), EncodingFormat.BASE64)
        assert peel(step2).final_output == payload


class TestReadableText:
    @pytest.mark.parametrize(
        "text",
        [
            "password",
            "Password1234",
            "dragon77",
            "SUMMER22",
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

    @pytest.mark.parametrize("count", [2, 8])
    def test_stops_at_list_of_digests(self, count: int) -> None:
        """
        Checks that a column of digests is not joined into one long hex string
        """
        digests = "\n".join(
            encode(sample_bytes(64,
                                seed),
                   EncodingFormat.HEX) for seed in range(count)
        ).encode("utf-8")
        assert peel(encode(digests, EncodingFormat.BASE64)).final_output == digests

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
