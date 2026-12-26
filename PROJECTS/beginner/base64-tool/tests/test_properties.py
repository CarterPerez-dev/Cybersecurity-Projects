"""
©AngelaMos | 2026
test_properties.py

Property-based roundtrip and structural invariant tests using Hypothesis

Generates arbitrary binary and text inputs to verify that every
encode/decode pair is lossless and that encoded output meets format
constraints: ASCII-only, correct length multiples, correct character
sets, and URL form-encoding symmetry. Cross-format roundtrips are
verified in a single parametrized test. Detection is tested on text whose
third character is >, ?, or ~, the ones that base64url writes as - or _,
and on strings that come close to being encoded. One of their alphabets
contains the long s (U+017F), whose capital is the base32 letter S.

Tests:
  TestBase64Properties - roundtrip, ASCII output, length multiple of 4
  TestBase64UrlProperties - roundtrip, no +/ characters in output
  TestBase32Properties - roundtrip, uppercase output, length multiple of 8
  TestHexProperties - roundtrip, output length exactly double, lowercase hex chars only
  TestUrlProperties - text roundtrip, form encoding roundtrip for text and binary
  TestCrossFormatProperties - every format passes roundtrip for arbitrary binary
  TestDetectionProperties - base64url with - or _ is detected for any readable text, a format
                            with a score can decode the text

Connects to:
  encoders.py - all encode/decode functions under test
  detector.py - imports detect_best, score_all_formats
  constants.py - imports EncodingFormat
"""

from hypothesis import given, settings, strategies as st

from base64_tool.constants import EncodingFormat
from base64_tool.detector import detect_best, score_all_formats
from base64_tool.encoders import (
    decode,
    decode_base32,
    decode_base64,
    decode_base64url,
    decode_hex,
    decode_url,
    encode,
    encode_base32,
    encode_base64,
    encode_base64url,
    encode_hex,
    encode_url,
    try_decode,
)


NEARLY_ENCODED = st.sampled_from(["Aa1+/=\n", "Aa1-_=", "A2\u017f= ", "0aF: ", "a%41 "])


class TestBase64Properties:
    @given(st.binary())
    def test_roundtrip(self, data: bytes) -> None:
        """
        Checks that arbitrary binary data survives a base64 encode-decode cycle unchanged
        """
        assert decode_base64(encode_base64(data)) == data

    @given(st.binary(min_size = 1))
    def test_encoded_is_ascii(self, data: bytes) -> None:
        """
        Checks that base64 output is always valid ASCII
        """
        encoded = encode_base64(data)
        encoded.encode("ascii")

    @given(st.binary())
    def test_encoded_length_is_multiple_of_4(self, data: bytes) -> None:
        """
        Checks that base64 output length is always a multiple of 4
        """
        assert len(encode_base64(data)) % 4 == 0


class TestBase64UrlProperties:
    @given(st.binary())
    def test_roundtrip(self, data: bytes) -> None:
        """
        Checks that arbitrary binary data survives a base64url encode-decode cycle unchanged
        """
        assert decode_base64url(encode_base64url(data)) == data

    @given(st.binary(min_size = 1))
    def test_no_standard_base64_chars(self, data: bytes) -> None:
        """
        Checks that base64url output never contains + or /
        """
        encoded = encode_base64url(data)
        assert "+" not in encoded
        assert "/" not in encoded


class TestBase32Properties:
    @given(st.binary())
    def test_roundtrip(self, data: bytes) -> None:
        """
        Checks that arbitrary binary data survives a base32 encode-decode cycle unchanged
        """
        assert decode_base32(encode_base32(data)) == data

    @given(st.binary(min_size = 1))
    def test_encoded_is_uppercase(self, data: bytes) -> None:
        """
        Checks that base32 output is always uppercase
        """
        encoded = encode_base32(data)
        assert encoded == encoded.upper()

    @given(st.binary())
    def test_encoded_length_is_multiple_of_8(self, data: bytes) -> None:
        """
        Checks that base32 output length is always a multiple of 8
        """
        assert len(encode_base32(data)) % 8 == 0


class TestHexProperties:
    @given(st.binary())
    def test_roundtrip(self, data: bytes) -> None:
        """
        Checks that arbitrary binary data survives a hex encode-decode cycle unchanged
        """
        assert decode_hex(encode_hex(data)) == data

    @given(st.binary(min_size = 1))
    def test_encoded_length_is_double(self, data: bytes) -> None:
        """
        Checks that hex output is exactly twice the length of the input
        """
        assert len(encode_hex(data)) == len(data) * 2

    @given(st.binary())
    def test_encoded_is_hex_chars_only(self, data: bytes) -> None:
        """
        Checks that hex output contains only lowercase hex characters
        """
        encoded = encode_hex(data)
        assert all(c in "0123456789abcdef" for c in encoded)


class TestUrlProperties:
    @given(
        st.text(
            alphabet = st.
            characters(codec = "utf-8",
                       categories = ("L",
                                     "N",
                                     "P",
                                     "S",
                                     "Z"))
        )
    )
    @settings(max_examples = 200)
    def test_roundtrip(self, text: str) -> None:
        """
        Checks that arbitrary UTF-8 text survives a URL encode-decode cycle unchanged
        """
        data = text.encode("utf-8")
        assert decode_url(encode_url(data)) == data

    @given(
        st.text(
            alphabet = st.
            characters(codec = "utf-8",
                       categories = ("L",
                                     "N",
                                     "P",
                                     "S",
                                     "Z"))
        )
    )
    @settings(max_examples = 200)
    def test_form_roundtrip(self, text: str) -> None:
        """
        Checks that arbitrary UTF-8 text survives a form-encoded URL roundtrip unchanged
        """
        data = text.encode("utf-8")
        assert decode_url(encode_url(data, form = True), form = True) == data

    @given(st.binary())
    def test_form_roundtrip_of_binary(self, data: bytes) -> None:
        """
        Checks that arbitrary binary data survives a form-encoded URL roundtrip unchanged
        """
        assert decode_url(encode_url(data, form = True), form = True) == data


class TestCrossFormatProperties:
    @given(st.binary(min_size = 1, max_size = 256))
    def test_all_formats_roundtrip(self, data: bytes) -> None:
        """
        Checks that arbitrary binary data roundtrips losslessly through every format
        """
        for fmt in EncodingFormat:
            assert decode(encode(data, fmt), fmt) == data


class TestDetectionProperties:
    @given(st.from_regex(r"[ -~]{2}[>?~][ -~]*", fullmatch = True))
    def test_readable_base64url_is_detected(self, text: str) -> None:
        """
        Checks that printable text is found in its base64url form, whatever its length
        """
        data = text.encode("utf-8")
        encoded = encode_base64url(data)
        assert "-" in encoded or "_" in encoded
        result = detect_best(encoded)
        assert result is not None
        assert result.format == EncodingFormat.BASE64URL
        assert result.decoded == data

    @given(NEARLY_ENCODED.flatmap(st.text))
    @settings(max_examples = 1000)
    def test_scored_format_can_be_decoded(self, text: str) -> None:
        """
        Checks that a score lies between 0 and 1 and is 0 if the text cannot be decoded
        """
        for fmt, score in score_all_formats(text).items():
            assert 0 <= score <= 1
            assert score == 0 or try_decode(text, fmt) is not None
