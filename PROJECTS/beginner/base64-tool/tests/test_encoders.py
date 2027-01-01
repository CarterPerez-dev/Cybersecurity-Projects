"""
©AngelaMos | 2026
test_encoders.py

Unit tests for all encoder and decoder functions in encoders.py

Tests each format with known-good inputs, full roundtrips, whitespace
tolerance in decoders, missing padding, binary and unicode data, and,
except for URL, invalid input rejection. No text is invalid as URL, so
there the tests fix what becomes of a percent sign that starts no sequence.
Also covers the ENCODER_REGISTRY dispatch via encode() and decode(), and
the try_decode() safe wrapper.

Tests:
  TestBase64 - encode, decode, roundtrip, whitespace, binary, unicode, invalid input
  TestBase64Url - URL-safe character guarantees, roundtrip, missing padding, whitespace,
                  invalid input
  TestBase32 - encode, decode, lowercase tolerance, padding, missing padding, invalid input
  TestHex - encode, decode, colon/space/dash separator variants, wrapped lines, invalid
            input, bytes that a separator splits
  TestUrl - percent-encoding, form-encoding (plus signs), roundtrip, binary data, other
            percent signs
  TestRegistryDispatch - parametrized roundtrip for all formats, leftover bits, try_decode

Connects to:
  encoders.py - all functions under test
  constants.py - imports EncodingFormat
  samples.py - imports the JWT segments
"""

import binascii

import pytest

from base64_tool.constants import EncodingFormat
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
from tests.samples import JWT_PAYLOAD, JWT_SIGNATURE


class TestBase64:
    def test_encode_simple_text(self) -> None:
        """
        Checks that 'Hello World' encodes to the known base64 string
        """
        assert encode_base64(b"Hello World") == "SGVsbG8gV29ybGQ="

    def test_decode_simple_text(self) -> None:
        """
        Checks that a known base64 string decodes back to 'Hello World'
        """
        assert decode_base64("SGVsbG8gV29ybGQ=") == b"Hello World"

    def test_roundtrip(self) -> None:
        """
        Encodes then decodes an ASCII sentence and checks it matches the original
        """
        original = b"The quick brown fox jumps over the lazy dog"
        assert decode_base64(encode_base64(original)) == original

    def test_encode_empty(self) -> None:
        """
        Checks that encoding empty bytes produces an empty string
        """
        assert encode_base64(b"") == ""

    def test_decode_empty(self) -> None:
        """
        Checks that decoding an empty string produces empty bytes
        """
        assert decode_base64("") == b""

    def test_encode_binary_data(self) -> None:
        """
        Encodes all 256 byte values and checks the roundtrip is lossless
        """
        data = bytes(range(256))
        assert decode_base64(encode_base64(data)) == data

    def test_decode_with_whitespace(self) -> None:
        """
        Checks that a base64 string split across newlines still decodes correctly
        """
        encoded = "SGVs\nbG8g\nV29y\nbGQ="
        assert decode_base64(encoded) == b"Hello World"

    @pytest.mark.parametrize("text", ["!!!invalid!!!", "Zg", "Zg=", "Zg===", "Zg==Zg"])
    def test_decode_invalid_raises(self, text: str) -> None:
        """
        Checks that garbage characters and any padding but the right one raise an exception
        """
        with pytest.raises((ValueError, binascii.Error)):
            decode_base64(text)

    def test_encode_unicode(self) -> None:
        """
        Checks that multi-byte unicode survives a base64 roundtrip
        """
        data = "Hello 世界".encode()
        decoded = decode_base64(encode_base64(data))
        assert decoded == data


class TestBase64Url:
    def test_encode_with_url_chars(self) -> None:
        """
        Checks that URL-safe base64 writes - and _ where base64 writes + and /
        """
        data = b"\xfb\xef\xff"
        assert encode_base64(data) == "++//"
        assert encode_base64url(data) == "--__"

    def test_decode_url_safe(self) -> None:
        """
        Checks that - and _ decode to the values that + and / have in base64
        """
        assert decode_base64url("--__") == b"\xfb\xef\xff"

    def test_roundtrip(self) -> None:
        """
        Encodes then decodes a URL string and checks it matches the original
        """
        original = b"https://example.com?token=abc+def/ghi"
        assert decode_base64url(encode_base64url(original)) == original

    def test_decode_without_padding(self) -> None:
        """
        Checks that JWT segments, which are written without padding, decode in full
        """
        claims = b'{"sub":"1234567890","name":"John Doe","iat":1516239022}'
        assert decode_base64url(JWT_PAYLOAD) == claims
        assert len(decode_base64url(JWT_SIGNATURE)) == 32

    def test_decode_with_whitespace(self) -> None:
        """
        Checks that base64url split across lines still decodes correctly
        """
        assert decode_base64url("SGVs\nbG8g\r\nPz8_\n") == b"Hello ???"

    @pytest.mark.parametrize(
        "text",
        [
            "SGVsbG8=V29ybGQ=",
            "SGVs*bG8=",
            "!!!!",
            "ab+c",
            "ab/c",
            "Z",
            "Zg=",
            "Zg===",
        ],
    )
    def test_decode_invalid_raises(self, text: str) -> None:
        """
        Checks that text outside the URL-safe alphabet and incomplete padding are errors
        """
        with pytest.raises(ValueError):
            decode_base64url(text)


class TestBase32:
    def test_encode_simple(self) -> None:
        """
        Checks that 'Hello' encodes to its known base32 representation
        """
        assert encode_base32(b"Hello") == "JBSWY3DP"

    def test_decode_simple(self) -> None:
        """
        Checks that a known base32 string decodes to 'Hello'
        """
        assert decode_base32("JBSWY3DP") == b"Hello"

    def test_roundtrip(self) -> None:
        """
        Encodes then decodes a short sentence and checks it matches the original
        """
        original = b"Base32 encoding test"
        assert decode_base32(encode_base32(original)) == original

    def test_decode_lowercase_accepted(self) -> None:
        """
        Checks that lowercase base32 input is accepted and decoded correctly
        """
        assert decode_base32("jbswy3dp") == b"Hello"

    def test_decode_with_padding(self) -> None:
        """
        Checks that a padded base32 string decodes to 'Hello World'
        """
        assert decode_base32("JBSWY3DPEBLW64TMMQ======") == b"Hello World"

    def test_decode_without_padding(self) -> None:
        """
        Checks that base32 written without padding, as TOTP secrets are, decodes in full
        """
        assert decode_base32("JBSWY3DPEBLW64TMMQ") == b"Hello World"

    def test_decode_impossible_length_raises(self) -> None:
        """
        Checks that a length no base32 encoder produces is an error
        """
        with pytest.raises(ValueError):
            decode_base32("JBSWY3DPE")

    @pytest.mark.parametrize(
        "text",
        ["JBSWY3D1",
         "JBSW*3DP",
         "JB\u017fWY3DP",
         "MY=",
         "MY=====",
         "MY======="],
    )
    def test_decode_invalid_raises(self, text: str) -> None:
        """
        Checks that text outside the alphabet and incomplete padding are errors, even if the
        capital of a letter is in the alphabet
        """
        with pytest.raises(ValueError):
            decode_base32(text)


class TestHex:
    def test_encode_simple(self) -> None:
        """
        Checks that bytes \\xca\\xfe encode to the hex string 'cafe'
        """
        assert encode_hex(b"\xca\xfe") == "cafe"

    def test_decode_simple(self) -> None:
        """
        Checks that 'cafe' decodes to the bytes \\xca\\xfe
        """
        assert decode_hex("cafe") == b"\xca\xfe"

    def test_decode_with_colons(self) -> None:
        """
        Checks that colon-separated hex decodes correctly
        """
        assert decode_hex("ca:fe:ba:be") == b"\xca\xfe\xba\xbe"

    def test_decode_with_spaces(self) -> None:
        """
        Checks that space-separated hex decodes correctly
        """
        assert decode_hex("ca fe ba be") == b"\xca\xfe\xba\xbe"

    def test_decode_with_dashes(self) -> None:
        """
        Checks that dash-separated hex decodes correctly
        """
        assert decode_hex("ca-fe-ba-be") == b"\xca\xfe\xba\xbe"

    def test_decode_with_dots(self) -> None:
        """
        Checks that dot-separated hex decodes correctly
        """
        assert decode_hex("ca.fe.ba.be") == b"\xca\xfe\xba\xbe"

    def test_decode_with_line_breaks(self) -> None:
        """
        Checks that hex wrapped into lines decodes correctly, even in the middle of a byte
        """
        assert decode_hex("cafeb\r\nabe\n") == b"\xca\xfe\xba\xbe"
        assert decode_hex("cafeb\n    abe") == b"\xca\xfe\xba\xbe"
        assert decode_hex("ca:fe:\n    ba:be") == b"\xca\xfe\xba\xbe"

    @pytest.mark.parametrize("text", ["caf", "cafg", "ca,fe", "ca:f"])
    def test_decode_invalid_raises(self, text: str) -> None:
        """
        Checks that half a byte and anything that is not hex are errors
        """
        with pytest.raises(ValueError):
            decode_hex(text)

    @pytest.mark.parametrize("text", ["0:1b:21:a:b:c", "bad dad", "c-a", "c\u00a0a"])
    def test_decode_split_byte_raises(self, text: str) -> None:
        """
        Checks that digits on both sides of a separator are not joined into one byte
        """
        with pytest.raises(ValueError, match = "every byte needs two digits"):
            decode_hex(text)

    def test_decode_uppercase(self) -> None:
        """
        Checks that uppercase hex input decodes correctly
        """
        assert decode_hex("CAFE") == b"\xca\xfe"

    def test_roundtrip(self) -> None:
        """
        Encodes then decodes a known string and checks no data is lost
        """
        original = b"Hello World"
        assert decode_hex(encode_hex(original)) == original


class TestUrl:
    def test_encode_special_chars(self) -> None:
        """
        Checks that every character with a meaning in a URL is percent-encoded
        """
        assert encode_url(b"/a b?c=d&e+f#g") == "%2Fa%20b%3Fc%3Dd%26e%2Bf%23g"

    def test_decode_percent_encoded(self) -> None:
        """
        Checks that %20 decodes to a space
        """
        assert decode_url("hello%20world") == b"hello world"

    def test_roundtrip(self) -> None:
        """
        Encodes then decodes a URL with a query string and checks it matches the original
        """
        original = b"path/to/file?key=value&other=test"
        assert decode_url(encode_url(original)) == original

    def test_form_encode_space_as_plus(self) -> None:
        """
        Checks that form encoding turns spaces into + and escapes a real plus sign
        """
        assert encode_url(b"1 + 1", form = True) == "1+%2B+1"

    def test_form_decode_plus_as_space(self) -> None:
        """
        Checks that a + is a space in form encoding and a plus sign everywhere else
        """
        assert decode_url("hello+world", form = True) == b"hello world"
        assert decode_url("hello+world") == b"hello+world"

    @pytest.mark.parametrize("form", [False, True])
    def test_every_byte_roundtrips(self, form: bool) -> None:
        """
        Checks that all 256 byte values survive, including those that are not UTF-8
        """
        data = bytes(range(256))
        assert decode_url(encode_url(data, form = form), form = form) == data

    def test_decode_keeps_overlong_utf8(self) -> None:
        """
        Checks that the overlong slash of a path traversal bypass is decoded byte for byte
        """
        decoded = decode_url("..%c0%af..%c0%afetc/passwd")
        assert decoded == b"..\xc0\xaf..\xc0\xafetc/passwd"

    @pytest.mark.parametrize("text", ["100% %zz", "%", "a%4", "%u0041"])
    def test_decode_keeps_other_percent_signs(self, text: str) -> None:
        """
        Checks that a % that two hex digits do not follow is a percent sign and no error
        """
        assert decode_url(text) == text.encode("utf-8")
        assert decode_url(text, form = True) == text.encode("utf-8")

    @pytest.mark.parametrize("text", ["%255c", "%%35c", "%%35%63", "%25%35%63"])
    def test_decode_double_encoded_backslash(self, text: str) -> None:
        """
        Checks that each way to hide %5c from a filter that decodes once comes out as %5c
        """
        assert decode_url(text) == b"%5c"

    def test_form_decode_keeps_escaped_plus(self) -> None:
        """
        Checks that form decoding tells an escaped plus sign from an encoded space
        """
        assert decode_url("caf%E9+1%2B1", form = True) == b"caf\xe9 1+1"


class TestRegistryDispatch:
    @pytest.mark.parametrize("fmt", list(EncodingFormat))
    def test_encode_decode_roundtrip(
        self,
        fmt: EncodingFormat,
    ) -> None:
        """
        Checks that all registered formats produce a lossless roundtrip via encode() and decode()
        """
        original = b"roundtrip test data"
        encoded = encode(original, fmt)
        decoded = decode(encoded, fmt)
        assert decoded == original

    @pytest.mark.parametrize(
        ("text",
         "fmt"),
        [
            ("Zh==",
             EncodingFormat.BASE64),
            ("Zh==",
             EncodingFormat.BASE64URL),
            ("Zh",
             EncodingFormat.BASE64URL),
            ("MZ======",
             EncodingFormat.BASE32),
            ("MZ",
             EncodingFormat.BASE32),
        ],
    )
    def test_leftover_bits_are_ignored(self, text: str, fmt: EncodingFormat) -> None:
        """
        Checks that no format rejects bits after the last byte that an encoder sets to zero
        """
        assert encode(b"f", fmt) != text
        assert decode(text, fmt) == b"f"

    def test_try_decode_valid(self) -> None:
        """
        Checks that try_decode returns the correct bytes for valid input
        """
        result = try_decode("SGVsbG8=", EncodingFormat.BASE64)
        assert result == b"Hello"

    def test_try_decode_invalid_returns_none(self) -> None:
        """
        Checks that try_decode returns None instead of raising for invalid base64
        """
        result = try_decode("!!!bad!!!", EncodingFormat.BASE64)
        assert result is None
