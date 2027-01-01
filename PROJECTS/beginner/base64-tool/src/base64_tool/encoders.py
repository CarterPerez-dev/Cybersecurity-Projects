"""
©AngelaMos | 2026
encoders.py

Encode and decode functions for all five supported formats

Provides individual encode/decode functions for base64, base64url,
base32, hex, and URL percent-encoding, plus a dispatch registry
(ENCODER_REGISTRY) that maps each EncodingFormat to its function pair.
The top-level encode(), decode(), and try_decode() functions route
calls through the registry. Only try_decode() catches decoding errors.

Every encoder takes any bytes and every decoder returns them unchanged.
Text is an error if any of it means nothing in its format: a character
outside the alphabet, a length that no encoder produces, or a part of the
padding. base64url and base32 may leave out all of it, as JWTs and TOTP
secrets do. In hex, half a byte is an error, also when a separator leaves
it, but wrapped text may go on in the next line in the middle of a byte.
In URL encoding, no text is an error. A % that two hex digits do not
follow is a percent sign, and attacks like %%35c depend on that.

Key exports:
  encode() - Encode bytes to string for a given format
  decode() - Decode string to bytes for a given format
  try_decode() - Like decode() but returns None on failure instead of raising
  ENCODER_REGISTRY - Dict mapping EncodingFormat to (encoder, decoder) function pairs
  EncoderFn, DecoderFn - Type aliases for encoder and decoder callables

Connects to:
  constants.py - imports EncodingFormat, block sizes, HEX_SEPARATORS
  detector.py - imports try_decode
  cli.py - imports encode, decode, encode_url, decode_url
  test_encoders.py - tests all functions directly
  test_properties.py - property-based roundtrip tests
  test_peeler.py - imports encode to build test inputs
"""

import base64 as b64
import binascii
from collections.abc import Callable
from urllib.parse import (
    quote,
    quote_plus,
    unquote_to_bytes,
)
from base64_tool.constants import (
    BASE32_BLOCK_SIZE,
    BASE64_BLOCK_SIZE,
    EncodingFormat,
    HEX_SEPARATORS,
)


type EncoderFn = Callable[[bytes], str]
type DecoderFn = Callable[[str], bytes]


def _restore_padding(text: str, block_size: int) -> str:
    """
    Adds the = signs after the last block of text that was written without any
    """
    return text if "=" in text else text + "=" * (-len(text) % block_size)


def encode_base64(data: bytes) -> str:
    """
    Encodes bytes as base64 with padding
    """
    return b64.b64encode(data).decode("ascii")


def decode_base64(data: str) -> bytes:
    """
    Decodes base64 that has its padding, also when it is wrapped into lines
    """
    cleaned = "".join(data.split())
    return b64.b64decode(cleaned, validate = True)


def encode_base64url(data: bytes) -> str:
    """
    Encodes bytes as base64url with padding
    """
    return b64.urlsafe_b64encode(data).decode("ascii")


def decode_base64url(data: str) -> bytes:
    """
    Decodes base64url with all of its padding or none, but rejects the + and / of base64
    """
    cleaned = "".join(data.split())
    if any(c in cleaned for c in "+/"):
        raise ValueError("'+' and '/' are not part of the base64url alphabet")
    return b64.b64decode(
        _restore_padding(cleaned,
                         BASE64_BLOCK_SIZE),
        altchars = b"-_",
        validate = True,
    )


def encode_base32(data: bytes) -> str:
    """
    Encodes bytes as base32 with padding
    """
    return b64.b32encode(data).decode("ascii")


def decode_base32(data: str) -> bytes:
    """
    Decodes base32 in either case, with all of its padding or none
    """
    cleaned = "".join(data.split())
    return b64.b32decode(
        _restore_padding(cleaned,
                         BASE32_BLOCK_SIZE),
        casefold = True,
    )


def encode_hex(data: bytes) -> str:
    """
    Encodes bytes as lowercase hex without separators
    """
    return data.hex()


def decode_hex(data: str) -> bytes:
    """
    Decodes hex in either case, with or without separators, which may not split a byte
    """
    unwrapped = "".join(line.strip() for line in data.splitlines())
    for sep in HEX_SEPARATORS:
        unwrapped = unwrapped.replace(sep, " ")
    groups = unwrapped.split()
    decoded = bytes.fromhex("".join(groups))
    if any(len(group) % 2 for group in groups):
        raise ValueError("a separator splits a byte, every byte needs two digits")
    return decoded


def encode_url(data: bytes, *, form: bool = False) -> str:
    """
    Percent-encodes bytes, and writes a space as + if form is set
    """
    if form:
        return quote_plus(data)
    return quote(data, safe = "")


def decode_url(data: str, *, form: bool = False) -> bytes:
    """
    Decodes percent sequences but keeps any other %, and reads + as a space if form is set
    """
    if form:
        return unquote_to_bytes(data.replace("+", " "))
    return unquote_to_bytes(data)


ENCODER_REGISTRY: dict[
    EncodingFormat,
    tuple[EncoderFn,
          DecoderFn],
] = {
    EncodingFormat.BASE64: (encode_base64,
                            decode_base64),
    EncodingFormat.BASE64URL: (encode_base64url,
                               decode_base64url),
    EncodingFormat.BASE32: (encode_base32,
                            decode_base32),
    EncodingFormat.HEX: (encode_hex,
                         decode_hex),
    EncodingFormat.URL: (
        lambda data: encode_url(data),
        lambda data: decode_url(data),
    ),
}


def encode(data: bytes, fmt: EncodingFormat) -> str:
    """
    Encodes bytes in the given format
    """
    encoder_fn, _ = ENCODER_REGISTRY[fmt]
    return encoder_fn(data)


def decode(data: str, fmt: EncodingFormat) -> bytes:
    """
    Decodes text from the given format, and raises ValueError if it is not valid
    """
    _, decoder_fn = ENCODER_REGISTRY[fmt]
    return decoder_fn(data)


def try_decode(data: str, fmt: EncodingFormat) -> bytes | None:
    """
    Decodes text like decode() does, but returns None instead of raising ValueError
    """
    try:
        return decode(data, fmt)
    except (
            ValueError,
            binascii.Error,
            UnicodeDecodeError,
            UnicodeEncodeError,
    ):
        return None
