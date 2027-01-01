"""
©AngelaMos | 2026
samples.py

Encoded strings and binary data shared by several test modules

HEX_OVER_BASE64 is the two-layer example of learn/03-IMPLEMENTATION.md, hex
over the base64 of "secret payload". The JWT segments are the payload and
the signature of the former example token of jwt.io. Like every JWT they are
base64url with the padding removed. sample_bytes() returns the same binary
data on every run, and wrap_lines() breaks encoded text into lines like
base64 and xxd -p do.

Connects to:
  test_encoders.py - decodes the JWT segments
  test_detector.py - scores HEX_OVER_BASE64, detects JWT segments and binary data
  test_peeler.py - peels HEX_OVER_BASE64 and encoded binary data
  test_cli.py - runs commands on HEX_OVER_BASE64, a JWT segment, and encoded binary data
"""

import hashlib
import textwrap


HEX_OVER_BASE64 = "6332566a636d563049484268655778765957513d"

JWT_PAYLOAD = (
    "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ"
)

JWT_SIGNATURE = "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"


def sample_bytes(size: int, seed: int = 0) -> bytes:
    """
    Returns binary data that looks random but depends only on its size and seed
    """
    return hashlib.shake_256(seed.to_bytes(4)).digest(size)


def wrap_lines(text: str, width: int) -> str:
    """
    Breaks text into lines of the given width, the last of which may be shorter
    """
    return "\n".join(textwrap.wrap(text, width))
