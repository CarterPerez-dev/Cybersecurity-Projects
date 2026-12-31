"""
©AngelaMos | 2026
samples.py

Encoded strings and binary data shared by several test modules

HEX_OVER_BASE64 is the two-layer example of learn/03-IMPLEMENTATION.md, hex
over the base64 of "secret payload". The JWT segments are the payload and
the signature of the former example token of jwt.io. Like every JWT they are
base64url with the padding removed. CERTIFICATE_BODY is the public root
certificate GlobalSign ECC Root CA R4 as a PEM file has it, without the BEGIN
and END lines. Its 480 bytes fill the last line, so it has no padding.
sample_bytes() returns the same binary data on every run, and wrap_lines()
breaks encoded text into lines like base64 and xxd -p do.

Connects to:
  test_encoders.py - decodes the JWT segments
  test_detector.py - scores HEX_OVER_BASE64, detects JWT segments and binary data
  test_peeler.py - peels HEX_OVER_BASE64, CERTIFICATE_BODY, and encoded binary data
  test_cli.py - runs commands on HEX_OVER_BASE64, a JWT segment, and encoded binary data
"""

import hashlib


HEX_OVER_BASE64 = "6332566a636d563049484268655778765957513d"

JWT_PAYLOAD = (
    "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ"
)

JWT_SIGNATURE = "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"

CERTIFICATE_BODY = """\
MIIB3DCCAYOgAwIBAgINAgPlfvU/k/2lCSGypjAKBggqhkjOPQQDAjBQMSQwIgYD
VQQLExtHbG9iYWxTaWduIEVDQyBSb290IENBIC0gUjQxEzARBgNVBAoTCkdsb2Jh
bFNpZ24xEzARBgNVBAMTCkdsb2JhbFNpZ24wHhcNMTIxMTEzMDAwMDAwWhcNMzgw
MTE5MDMxNDA3WjBQMSQwIgYDVQQLExtHbG9iYWxTaWduIEVDQyBSb290IENBIC0g
UjQxEzARBgNVBAoTCkdsb2JhbFNpZ24xEzARBgNVBAMTCkdsb2JhbFNpZ24wWTAT
BgcqhkjOPQIBBggqhkjOPQMBBwNCAAS4xnnTj2wlDp8uORkcA6SumuU5BwkWymOx
uYb4ilfBV85C+nOh92VC/x7BALJucw7/xyHlGKSq2XE/qNS5zowdo0IwQDAOBgNV
HQ8BAf8EBAMCAYYwDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQUVLB7rUW44kB/
+wpu+74zyTyjhNUwCgYIKoZIzj0EAwIDRwAwRAIgIk90crlgr/HmnKAWBVBfw147
bmF0774BxL4YSFlhgjICICadVGNA3jdgUM/I2O2dgq43mLyjj0xMqTQrbO/7lZsm
"""


def sample_bytes(size: int, seed: int = 0) -> bytes:
    """
    Returns binary data that looks random but depends only on its size and seed
    """
    return hashlib.shake_256(seed.to_bytes(4)).digest(size)


def wrap_lines(text: str, width: int) -> str:
    """
    Breaks text into lines of the given width, the last of which may be shorter
    """
    return "\n".join(text[i : i + width] for i in range(0, len(text), width))
