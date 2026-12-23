"""
©AngelaMos | 2026
__init__.py

The tests talk to a real MongoDB and Redis, because most of what can go
wrong here depends on how those two behave. They use the servers from
MONGO_URI and REDIS_URL but a database of their own on each, so running
them next to a development stack leaves its data alone.
"""

import os
import secrets
from urllib.parse import urlsplit


REDIS_TEST_DATABASE = 15


def _with_path(url: str, path: str) -> str:
    return urlsplit(url)._replace(path = f"/{path}").geturl()


os.environ["MONGO_URI"] = _with_path(
    os.environ.get("MONGO_URI",
                   "mongodb://localhost:27017"),
    f"siem_test_{secrets.token_hex(4)}",
)
os.environ["REDIS_URL"] = _with_path(
    os.environ.get("REDIS_URL",
                   "redis://localhost:6379"),
    str(REDIS_TEST_DATABASE),
)
os.environ["SECRET_KEY"] = secrets.token_hex(32)
os.environ["DEBUG"] = "false"
