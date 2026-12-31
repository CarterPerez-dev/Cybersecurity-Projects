"""
©AngelaMos | 2026
test_detector.py

Tests for format detection accuracy and edge cases in detector.py

Verifies that detect_best() and detect_encoding() correctly identify
each supported format from realistic input strings, that plain text
which merely fits an encoding alphabet is left alone, that multi-format
results are sorted by confidence, and that unrecognized or too-short
inputs return empty results or None.

Tests:
  TestDetectBase64 - padding, +/ characters, wrapped and empty lines, binary data, short
                     payloads, words, paths, and numbers
  TestDetectBase64Url - URL-safe -_ characters, JWT segments, wrapped lines, short text,
                        plain text, names, numbers, and UUIDs
  TestDetectBase32 - uppercase inputs, random case, binary data, groups, words and numbers
  TestDetectHex - separators, digests, wrapped lines, digits-only text, numbers
  TestDetectUrl - heavily and sparsely encoded strings, percent signs in sentences
  TestNames - names in camelCase that fit an alphabet are no format
  TestMissingSignal - no sum of bonuses outweighs a missing signal
  TestThreshold - precision of the comparison, thresholds other than the default
  TestDocumentedScores - examples that learn/ explains, update both together
  TestDetectMultiple - ties, sort order, no-match plain text, shortest and shorter strings
  TestDetectBest - highest confidence selection, None on no match

Connects to:
  detector.py - imports detect_best, detect_encoding, score_all_formats
  encoders.py - imports encode to build encoded data, the decoders of base32, base64, and
                base64url to show a decode
  constants.py - imports CONFIDENCE_THRESHOLD, MAX_IDENTIFIER_LENGTH, EncodingFormat
  samples.py - imports HEX_OVER_BASE64, the JWT segments, sample_bytes, wrap_lines
"""

import pytest

from base64_tool.constants import (
    CONFIDENCE_THRESHOLD,
    MAX_IDENTIFIER_LENGTH,
    EncodingFormat,
)
from base64_tool.detector import detect_best, detect_encoding, score_all_formats
from base64_tool.encoders import (
    decode_base32,
    decode_base64,
    decode_base64url,
    encode,
)
from tests.samples import (
    HEX_OVER_BASE64,
    JWT_PAYLOAD,
    JWT_SIGNATURE,
    sample_bytes,
    wrap_lines,
)


FILE_STARTS = {
    "exe": b"MZ\x90\0\3\0\0\0\4\0\0\0\xff\xff\0\0\xb8" + bytes(43),
    "elf": b"\x7fELF\2\1\1" + bytes(9) + b"\3\0\x3e\0\1" + bytes(39),
}


class TestDetectBase64:
    def test_standard_base64(self) -> None:
        """
        Checks that a padded base64 string is detected as base64 with high confidence
        """
        result = detect_best("SGVsbG8gV29ybGQ=")
        assert result is not None
        assert result.format == EncodingFormat.BASE64
        assert result.confidence == 0.95

    def test_base64_no_padding(self) -> None:
        """
        Checks that base64 without trailing = padding is still detected
        """
        result = detect_best("SGVsbG8gV29ybGQh")
        assert result is not None
        assert result.format == EncodingFormat.BASE64

    @pytest.mark.parametrize(
        "text",
        ["c3ViamVjdD8+",
         "bmFtZX4/",
         "c3ViamVjdD8+bmFtZX4/"],
    )
    def test_base64_with_plus_slash(self, text: str) -> None:
        """
        Checks that base64 containing a +, a /, or both is detected with full confidence
        """
        result = detect_best(text)
        assert result is not None
        assert result.format == EncodingFormat.BASE64
        assert result.confidence == 1.0

    def test_wrapped_lines(self) -> None:
        """
        Checks that base64 wrapped into lines, as in MIME and PEM, is detected
        """
        encoded = encode(sample_bytes(100), EncodingFormat.BASE64)
        result = detect_best(wrap_lines(encoded, 76))
        assert result is not None
        assert result.format == EncodingFormat.BASE64

    def test_indented_lines(self) -> None:
        """
        Checks that a base64 block is detected when it is indented, as in a YAML file
        """
        encoded = encode(sample_bytes(100), EncodingFormat.BASE64)
        result = detect_best(wrap_lines(encoded, 64).replace("\n", "\n    "))
        assert result is not None
        assert result.format == EncodingFormat.BASE64

    @pytest.mark.parametrize("fmt", [EncodingFormat.BASE64, EncodingFormat.BASE64URL])
    def test_empty_lines(self, fmt: EncodingFormat) -> None:
        """
        Checks that empty lines around and between the lines of a block do not count
        """
        encoded = encode(sample_bytes(100), fmt)
        double_spaced = wrap_lines(encoded, 64).replace("\n", "\n\n")
        result = detect_best(f"\n{double_spaced}\n\n")
        assert result is not None
        assert result.format == fmt

    def test_digits_before_the_capital(self) -> None:
        """
        Checks that digits between a lowercase letter and a capital do not hide the signal
        """
        result = detect_best("7f3Q")
        assert result is not None
        assert result.format == EncodingFormat.BASE64
        assert result.decoded == b"\xed\xfd\xd0"

    @pytest.mark.parametrize(
        ("size",
         "least"),
        [(6,
          70),
         (9,
          90),
         (12,
          95),
         (24,
          100)],
    )
    def test_binary_without_padding(self, size: int, least: int) -> None:
        """
        Checks that the case of its letters is enough to detect base64 of most binary data
        """
        samples = [sample_bytes(size, seed) for seed in range(100)]
        results = [detect_best(encode(data, EncodingFormat.BASE64)) for data in samples]
        formats = [result.format for result in results if result is not None]
        assert formats.count(EncodingFormat.BASE64) >= least

    def test_long_filler_is_no_name(self) -> None:
        """
        Checks that a row of the same letter does not hide a program that comes after it
        """
        data = b"\xaa" * 120 + FILE_STARTS["exe"]
        encoded = encode(data, EncodingFormat.BASE64)
        assert encoded.startswith("q" * MAX_IDENTIFIER_LENGTH)
        result = detect_best(encoded)
        assert result is not None
        assert result.format == EncodingFormat.BASE64

    @pytest.mark.parametrize("size", [12, 15, 24, 30, 48, 60])
    @pytest.mark.parametrize("start", FILE_STARTS.values(), ids = list(FILE_STARTS))
    def test_start_of_a_program(self, start: bytes, size: int) -> None:
        """
        Checks that long runs of zero bytes, which are capitals in base64, do not look like words
        """
        result = detect_best(encode(start[: size], EncodingFormat.BASE64))
        assert result is not None
        assert result.format == EncodingFormat.BASE64

    @pytest.mark.parametrize("fmt", [EncodingFormat.BASE64, EncodingFormat.BASE64URL])
    def test_calls_in_machine_code(self, fmt: EncodingFormat) -> None:
        """
        Checks that rows of 0xFF bytes, which are slashes in base64, do not look like words
        """
        calls = [b"\xe8" + sample_bytes(1, seed) for seed in range(18)]
        result = detect_best(encode(b"\xff\xff\xff".join(calls), fmt))
        assert result is not None
        assert result.format == fmt

    def test_single_case_text_payload(self) -> None:
        """
        Checks that base64 without a lowercase letter is detected when it decodes to text
        """
        result = detect_best(encode(b"ADMINS", EncodingFormat.BASE64))
        assert result is not None
        assert result.format == EncodingFormat.BASE64

    @pytest.mark.parametrize(
        ("payload",
         "is_detected"),
        [
            (b"abc",
             True),
            (b"123",
             True),
            (b"ls\n",
             True),
            (b"a=1",
             False),
            (b"main()",
             True),
            (b"user:root",
             True),
        ],
    )
    def test_punctuation_in_a_short_payload(
        self,
        payload: bytes,
        is_detected: bool,
    ) -> None:
        """
        Checks that a decode of only three bytes proves nothing if it has punctuation
        """
        result = detect_best(encode(payload, EncodingFormat.BASE64))
        assert (result is not None) == is_detected

    @pytest.mark.parametrize(
        "text",
        [
            "file",
            "byte",
            "also",
            "List",
            "password",
            "Password",
            "PASSWORD",
            "The quick brown fox",
            "/usr/bin/python3",
            "/home/Alice/Docs",
            "admin\nroot\nGuest\nbackup",
            "getUserName\nrunJob\nstopIt2",
            "getUser\nsetUser\ndeleteUser",
        ],
    )
    def test_words_and_paths_not_detected(self, text: str) -> None:
        """
        Checks that words, paths, and lists of names in the base64 alphabet are not detected
        """
        assert detect_encoding(text) == []

    def test_numbers_not_detected(self) -> None:
        """
        Checks that a number is not detected although it decodes to printable characters
        """
        assert decode_base64("0644") == "\u04ee8".encode()
        assert detect_encoding("0644") == []


class TestDetectBase64Url:
    def test_url_safe_chars(self) -> None:
        """
        Checks that a string with - and _ is detected as base64url and not as base64
        """
        [result] = detect_encoding("c3ViamVjdD8-bmFtZX4_")
        assert result.format == EncodingFormat.BASE64URL
        assert result.confidence == 0.95

    @pytest.mark.parametrize(
        ("segment",
         "confidence"),
        [(JWT_PAYLOAD,
          0.7),
         (JWT_SIGNATURE,
          0.8)],
    )
    def test_jwt_segments(self, segment: str, confidence: float) -> None:
        """
        Checks that base64url without padding is detected, more surely if it has a - or _
        """
        result = detect_best(segment)
        assert result is not None
        assert result.format == EncodingFormat.BASE64URL
        assert result.confidence == confidence

    @pytest.mark.parametrize("payload", [b"ADMIN?", b"HOLDOVER?", b"GET /?", b"Om~'"])
    def test_text_payload_without_inner_capital(self, payload: bytes) -> None:
        """
        Checks that a readable decode is enough if no capital follows a lowercase letter
        """
        [result] = detect_encoding(encode(payload, EncodingFormat.BASE64URL))
        assert result.format == EncodingFormat.BASE64URL
        assert result.confidence == 0.85
        assert result.decoded == payload

    @pytest.mark.parametrize(
        "text",
        [
            "my_variable_name",
            "Content-Type",
            "Report_2026_v2",
            "KEY_ESC",
            "150-151",
            "245-359-0614",
            "53a6447b-cb7c-6158-baee-94f897acfecc",
            "53A6447B-CB7C-6158-BAEE-94F897ACFECC",
            "user_id=",
            "my_user_nam=",
        ],
    )
    def test_identifiers_not_detected(self, text: str) -> None:
        """
        Checks that names, numbers, and UUIDs with a - or _ are not detected, even before a =
        """
        assert detect_encoding(text) == []

    @pytest.mark.parametrize(
        "text",
        ["user",
         "pass1",
         "secret",
         "admin:admin",
         "uid=0",
         "`id`"],
    )
    def test_short_text_without_padding(self, text: str) -> None:
        """
        Checks that unpadded base64url of a short text is detected without a - or _
        """
        encoded = encode(text.encode("utf-8"), EncodingFormat.BASE64URL).rstrip("=")
        result = detect_best(encoded)
        assert result is not None
        assert result.decoded == text.encode("utf-8")

    @pytest.mark.parametrize(
        ("encoded",
         "decoded"),
        [
            ("cGxhbg",
             b"plan"),
            ("YWJhbmRvbg",
             b"abandon"),
            ("YnkgdXNlcg",
             b"by user"),
            ("WkdselltRnVaQQ",
             b"ZGlzYmFuZA"),
        ],
    )
    def test_plain_text_in_long_words(self, encoded: str, decoded: bytes) -> None:
        """
        Checks that one inner capital is enough for a word or for seven letters and digits
        """
        [result] = detect_encoding(encoded)
        assert result.format == EncodingFormat.BASE64URL
        assert result.confidence == CONFIDENCE_THRESHOLD
        assert result.decoded == decoded

    def test_wrapped_lines(self) -> None:
        """
        Checks that base64url wrapped into lines is detected, wherever its dashes are
        """
        encoded = encode(sample_bytes(100), EncodingFormat.BASE64URL)
        assert "-" in encoded
        result = detect_best(wrap_lines(encoded, 20))
        assert result is not None
        assert result.format == EncodingFormat.BASE64URL

    @pytest.mark.parametrize(
        ("text",
         "decoded"),
        [
            ("closed",
             b"rZ,y"),
            ("allied",
             b"jYby"),
            ("end2end",
             b"zwvzw"),
            ("7f3QaA",
             b"\xed\xfd\xd0h"),
        ],
    )
    def test_words_not_detected(self, text: str, decoded: bytes) -> None:
        """
        Checks that without - or _ neither a readable decode nor random case is enough alone
        """
        assert decode_base64url(text) == decoded
        assert score_all_formats(text)[EncodingFormat.BASE64URL] == 0.0


class TestDetectBase32:
    def test_standard_base32(self) -> None:
        """
        Checks that a padded uppercase base32 string is detected with sufficient confidence
        """
        result = detect_best("JBSWY3DPEBLW64TMMQ======")
        assert result is not None
        assert result.format == EncodingFormat.BASE32
        assert result.confidence == 0.85

    def test_base32_uppercase(self) -> None:
        """
        Checks that a short uppercase base32 string is detected
        """
        result = detect_best("JBSWY3DP")
        assert result is not None
        assert result.format == EncodingFormat.BASE32

    def test_base32_lowercase(self) -> None:
        """
        Checks that base32 written in lowercase is detected with less confidence
        """
        result = detect_best("jbswy3dpeblw64tmmq======")
        assert result is not None
        assert result.format == EncodingFormat.BASE32
        assert result.confidence == 0.75

    @pytest.mark.parametrize(
        ("text",
         "decoded"),
        [
            ("JBCUYTCP",
             b"HELLO"),
            ("KRXWWZLO",
             b"Token"),
            ("NZXSAZDBORQQ",
             b"no data"),
            ("JNFFKRZWGNKEMRJVLJIQ",
             b"KJUG63TFE5ZQ"),
        ],
    )
    def test_text_payload_without_digits(self, text: str, decoded: bytes) -> None:
        """
        Checks that letters are base32 if a word or seven letters and digits are decoded
        """
        result = detect_best(text)
        assert result is not None
        assert result.format == EncodingFormat.BASE32
        assert result.decoded == decoded

    @pytest.mark.parametrize("size", [10, 14, 19, 20, 32])
    def test_base32_of_binary(self, size: int) -> None:
        """
        Checks that base32 is not mistaken for base64 when it decodes to binary data
        """
        result = detect_best(encode(sample_bytes(size), EncodingFormat.BASE32))
        assert result is not None
        assert result.format == EncodingFormat.BASE32

    def test_control_characters_are_not_text(self) -> None:
        """
        Checks that base32 is not mistaken for base64 that decodes to almost readable text
        """
        assert decode_base64("ISFHB3VSRMWMECUK") == b"!!G\x07uRD\xc5\x8c\x10%\n"
        result = detect_best("ISFHB3VSRMWMECUK")
        assert result is not None
        assert result.format == EncodingFormat.BASE32

    @pytest.mark.parametrize(
        "text",
        ["JBSW Y3DP EHPK 3PXP",
         "JBSWY3DPEBLW64TMMQ"],
    )
    def test_grouped_or_unpadded(self, text: str) -> None:
        """
        Checks that base32 is detected in groups of four and without its padding
        """
        result = detect_best(text)
        assert result is not None
        assert result.format == EncodingFormat.BASE32

    def test_padding_without_digits(self) -> None:
        """
        Checks that padding is enough to detect base32 when the decode is not readable
        """
        result = detect_best("QA======")
        assert result is not None
        assert result.format == EncodingFormat.BASE32
        assert result.decoded == b"\x80"

    @pytest.mark.parametrize(
        "text",
        [
            "absolute",
            "instance",
            "industry",
            "KEYWORDS",
            "BUFFERSZ",
            "instanceof",
            "objecttype",
            "test data",
            "javaScript",
            "GREEN",
            "SHA256SUMS",
            "22334455",
        ],
    )
    def test_words_and_numbers_not_detected(self, text: str) -> None:
        """
        Checks that words and numbers in the base32 alphabet are not detected
        """
        assert detect_encoding(text) == []

    def test_other_whitespace_is_not_text(self) -> None:
        """
        Checks that a decode with a form feed between two words does not count as words
        """
        assert decode_base32("KBSXIZIMOJQXMZLO") == b"Pete\x0craven"
        assert detect_encoding("KBSXIZIMOJQXMZLO") == []

    def test_random_case(self) -> None:
        """
        Checks that base32 is among the formats if some DNS resolver has changed its case
        """
        formats = [result.format for result in detect_encoding("jBsWy3DpEhPk3PxP")]
        assert formats == [EncodingFormat.BASE64, EncodingFormat.BASE32]

    def test_letters_outside_the_alphabet_not_detected(self) -> None:
        """
        Checks that a letter whose capital is in the base32 alphabet does not count as one
        """
        assert detect_encoding("JB\u017fWY3DP") == []


class TestDetectHex:
    def test_hex_with_letters(self) -> None:
        """
        Checks that a hex string containing alpha characters is detected as hex
        """
        result = detect_best("48656c6c6f20576f726c64")
        assert result is not None
        assert result.format == EncodingFormat.HEX
        assert result.confidence == 0.8

    def test_hex_with_colons(self) -> None:
        """
        Checks that colon-separated hex bytes are detected as hex
        """
        result = detect_best("48:65:6c:6c:6f:20:57:6f:72:6c:64")
        assert result is not None
        assert result.format == EncodingFormat.HEX
        assert result.confidence == 1.0

    @pytest.mark.parametrize(
        ("text",
         "confidence"),
        [
            ("48656C6c6F20576F726c64",
             0.7),
            ("48656C6C6F20576F726C64",
             0.8),
            ("cafeba",
             0.6),
            ("cafebabe",
             0.65),
            ("cafe babe",
             0.85),
        ],
    )
    def test_certainty(self, text: str, confidence: float) -> None:
        """
        Checks that a single case, eight digits, and separators each make hex more certain
        """
        assert score_all_formats(text)[EncodingFormat.HEX] == confidence

    @pytest.mark.parametrize(
        ("address",
         "confidence"),
        [("aa:bb:cc:dd:ee:ff",
          0.85),
         ("aabbccddeeff",
          0.65)],
    )
    def test_mac_address(self, address: str, confidence: float) -> None:
        """
        Checks that letters are enough to detect hex that does not decode to text
        """
        result = detect_best(address)
        assert result is not None
        assert result.format == EncodingFormat.HEX
        assert result.confidence == confidence

    def test_hex_with_non_breaking_spaces(self) -> None:
        """
        Checks that hex copied from a web page is detected and can be decoded
        """
        result = detect_best("48\u00a065\u00a06c\u00a06c\u00a06f")
        assert result is not None
        assert result.format == EncodingFormat.HEX
        assert result.decoded == b"Hello"

    @pytest.mark.parametrize(
        "digest",
        ["d41d8cd98f00b204e9800998ecf8427e",
         "D41D8CD98F00B204E9800998ECF8427E"],
    )
    def test_digest_in_either_case(self, digest: str) -> None:
        """
        Checks that a digest is detected as hex whether it is lowercase or uppercase
        """
        result = detect_best(digest)
        assert result is not None
        assert result.format == EncodingFormat.HEX

    def test_hex_wrapped_lines(self) -> None:
        """
        Checks that hex wrapped into lines, as xxd -p prints it, is detected
        """
        encoded = encode(sample_bytes(100), EncodingFormat.HEX)
        result = detect_best(wrap_lines(encoded, 60))
        assert result is not None
        assert result.format == EncodingFormat.HEX

    @pytest.mark.parametrize("payload", [b"SECRET", b"test data"])
    def test_digits_that_decode_to_text(self, payload: bytes) -> None:
        """
        Checks that hex without any letters is detected when it decodes to words
        """
        encoded = encode(payload, EncodingFormat.HEX)
        assert encoded.isdigit()
        result = detect_best(encoded)
        assert result is not None
        assert result.format == EncodingFormat.HEX
        assert result.decoded == payload

    @pytest.mark.parametrize("text", ["bad dad", "fee-bed", "bad dad be", "dead bee"])
    def test_words_not_detected(self, text: str) -> None:
        """
        Checks that words spelled with the letters a to f are not read as half bytes
        """
        assert detect_encoding(text) == []
        assert score_all_formats(text)[EncodingFormat.HEX] == 0.0

    @pytest.mark.parametrize(
        "text",
        [
            "1234567890",
            "1766443260",
            "5551234567",
            "617326624931",
            "20261222",
            "123456",
            "20:45:30",
            "10.10.10.10",
            "40.50.60.70",
            "192.168.10.1",
            "2001:db8:85a3::8a2e:370:7334",
            "2026-12-22",
            "555-123-4567",
        ],
    )
    def test_numbers_not_detected(self, text: str) -> None:
        """
        Checks that numbers, times, dates, and IP addresses are not detected as hex
        """
        assert detect_encoding(text) == []


class TestDetectUrl:
    def test_url_encoded(self) -> None:
        """
        Checks that a string with percent-encoded characters is detected as URL encoding
        """
        result = detect_best("hello%20world%21%40%23")
        assert result is not None
        assert result.format == EncodingFormat.URL

    def test_heavily_encoded(self) -> None:
        """
        Checks that a heavily percent-encoded string is detected with sufficient confidence
        """
        result = detect_best("%48%65%6C%6C%6F%20%57%6F%72%6C%64")
        assert result is not None
        assert result.format == EncodingFormat.URL
        assert result.confidence == 0.95

    @pytest.mark.parametrize(
        "text",
        [
            "%3Cscript%3Ealert(1)%3C/script%3E",
            "%253Cscript%253Ealert(1)%253C/script%253E",
            "..%252F..%252F..%252F..%252Fetc%252Fpasswd",
            "hello%20world",
            "SGVsbG8gV29ybGQ%3D",
        ],
    )
    def test_sparsely_encoded(self, text: str) -> None:
        """
        Checks that a few percent sequences in readable text are enough for detection
        """
        result = detect_best(text)
        assert result is not None
        assert result.format == EncodingFormat.URL

    def test_line_break_at_the_end(self) -> None:
        """
        Checks that a final line break does not count as whitespace inside the text
        """
        result = detect_best("hello%20world\n")
        assert result is not None
        assert result.format == EncodingFormat.URL

    def test_binary_counts_less_than_text(self) -> None:
        """
        Checks that percent-encoded bytes score less when they are not readable
        """
        assert score_all_formats("caf%C3%A9")[EncodingFormat.URL] == 0.87
        assert score_all_formats("caf%E9")[EncodingFormat.URL] == 0.65

    @pytest.mark.parametrize(
        "text",
        ["Total: %5d items",
         "a 15%add-on fee applies"],
    )
    def test_percent_in_sentence_not_detected(self, text: str) -> None:
        """
        Checks that a percent sign in ordinary text is not taken for percent-encoding
        """
        assert detect_encoding(text) == []


class TestNames:
    @pytest.mark.parametrize(
        "name",
        [
            "isOk",
            "iPad",
            "IntN",
            "UserId",
            "cmdGet",
            "endTag",
            "endVal",
            "MyBody",
            "KeySize",
            "dllName",
            "cmdName",
            "encName",
            "userName",
            "loadData",
            "isActive",
            "initOnce",
            "LinkedIn",
            "iPhone15",
            "Python37",
            "toBase64",
            "minInt64",
            "objectType",
            "instanceOf",
            "JavaScript",
            "FileSystem",
            "InvalidKey",
            "innerHTML",
            "data-testId",
            "my_userName",
            "X-RequestId",
            "getUserInfoX",
            "InstanceInfo",
            "localStorage",
            "toJSONString",
            "src/userName",
            "XMLHttpRequest",
            "addEventListener",
            "float64Histogram",
            "NullPointerException",
            "HttpServletRequestWrapper",
        ],
    )
    def test_name_in_camel_case_not_detected(self, name: str) -> None:
        """
        Checks that a name whose words begin with capitals is not detected as any format
        """
        assert detect_encoding(name) == []


class TestMissingSignal:
    @pytest.mark.parametrize(
        ("text",
         "fmt"),
        [
            ("aic+enob",
             EncodingFormat.BASE64),
            ("cmd/UserList",
             EncodingFormat.BASE64),
            ("PASSWORD",
             EncodingFormat.BASE32),
            ("40.50.60.70",
             EncodingFormat.HEX),
        ],
    )
    def test_bonuses_do_not_make_up_for_it(
        self,
        text: str,
        fmt: EncodingFormat,
    ) -> None:
        """
        Checks that text which earns every other bonus still stays below the threshold
        """
        assert 0 < score_all_formats(text)[fmt] < CONFIDENCE_THRESHOLD


class TestThreshold:
    def test_score_counts_as_it_is_shown(self) -> None:
        """
        Checks that a score shown as 60% is not rejected for being slightly less
        """
        request = "GET /?q=%27%20OR%201%3D1 HTTP/1.1"
        assert score_all_formats(request)[EncodingFormat.URL] == CONFIDENCE_THRESHOLD
        assert [r.format for r in detect_encoding(request)] == [EncodingFormat.URL]

    def test_threshold_can_be_chosen(self) -> None:
        """
        Checks that a lower threshold adds the formats it lets through, best first
        """
        digest = "D41D8CD98F00B204E9800998ECF8427E"
        assert [r.format for r in detect_encoding(digest)] == [EncodingFormat.HEX]
        assert [r.format for r in detect_encoding(digest, threshold = 0.3)] == [
            EncodingFormat.HEX,
            EncodingFormat.BASE64,
        ]
        assert detect_best(digest, threshold = 0.7) is None

    @pytest.mark.parametrize(
        "text",
        ["just plain text",
         "admin\nroot\nGuest\nbackup",
         "SHA256SUMS"],
    )
    def test_threshold_of_zero(self, text: str) -> None:
        """
        Checks that formats their scorer ruled out are never reported
        """
        assert detect_encoding(text, threshold = 0.0) == []


class TestDocumentedScores:
    @pytest.mark.parametrize(
        ("text",
         "fmt",
         "score"),
        [
            ("SGVsbG8gV29ybGQ=",
             EncodingFormat.BASE64,
             0.95),
            ("CAFE",
             EncodingFormat.HEX,
             0.6),
            ("CAFE",
             EncodingFormat.BASE64,
             0.25),
            (HEX_OVER_BASE64,
             EncodingFormat.HEX,
             0.8),
            (HEX_OVER_BASE64,
             EncodingFormat.BASE64,
             0.3),
            ("D41D8CD98F00B204E9800998ECF8427E",
             EncodingFormat.HEX,
             0.65),
            ("D41D8CD98F00B204E9800998ECF8427E",
             EncodingFormat.BASE64,
             0.3),
            ("hello%20world",
             EncodingFormat.URL,
             0.69),
            ("kernel32",
             EncodingFormat.BASE32,
             0.6),
        ],
    )
    def test_examples_in_learn(
        self,
        text: str,
        fmt: EncodingFormat,
        score: float,
    ) -> None:
        """
        Checks that the scores quoted in learn/ are the ones the scorers give
        """
        assert score_all_formats(text)[fmt] == score


class TestDetectMultiple:
    def test_tie_goes_to_smaller_alphabet(self) -> None:
        """
        Checks that base32 ranks before base64 when both alphabets fit equally well
        """
        results = detect_encoding(encode(sample_bytes(14), EncodingFormat.BASE32))
        assert [r.format for r in results] == [
            EncodingFormat.BASE32,
            EncodingFormat.BASE64,
        ]
        assert results[0].confidence == results[1].confidence

    def test_returns_sorted_by_confidence(self) -> None:
        """
        Checks that multiple detection results come back sorted highest confidence first
        """
        first, second = detect_encoding(encode(b"ADMINS", EncodingFormat.BASE64))
        assert (first.format, first.confidence) == (EncodingFormat.BASE64, 0.85)
        assert (second.format, second.confidence) == (EncodingFormat.BASE32, 0.7)

    def test_no_match_returns_empty(self) -> None:
        """
        Checks that plain unencoded text returns no detection results
        """
        results = detect_encoding("hello world")
        assert results == []

    @pytest.mark.parametrize("text", ["ab", "aGk", "%41"])
    def test_short_string_returns_empty(self, text: str) -> None:
        """
        Checks that strings below the minimum length return no results
        """
        assert detect_encoding(text) == []

    @pytest.mark.parametrize(
        ("text",
         "fmt"),
        [
            ("SGk=",
             EncodingFormat.BASE64),
            ("Pz8_",
             EncodingFormat.BASE64URL),
            ("CAFE",
             EncodingFormat.HEX),
            ("a%21",
             EncodingFormat.URL),
        ],
    )
    def test_shortest_string(self, text: str, fmt: EncodingFormat) -> None:
        """
        Checks that a string of exactly the minimum length can be detected
        """
        assert [r.format for r in detect_encoding(text)] == [fmt]


class TestDetectBest:
    def test_returns_highest_confidence(self) -> None:
        """
        Checks that detect_best returns the first of several items from detect_encoding
        """
        encoded = encode(b"ADMINS", EncodingFormat.BASE64)
        first, _ = detect_encoding(encoded)
        assert detect_best(encoded) == first

    @pytest.mark.parametrize("text", ["not encoded at all!", "GET /caf%E9 HTTP/1.1"])
    def test_no_match_returns_none(self, text: str) -> None:
        """
        Checks that detect_best returns None when no format reaches the threshold
        """
        assert detect_best(text) is None
