"""
©AngelaMos | 2026
__init__.py

The tests talk to a real MongoDB and Redis, because most of what can go
wrong here depends on how those two behave. They use the servers from
MONGO_URI and REDIS_URL but a database of their own on each, so running
them next to a development stack leaves its data alone. They empty those
databases before every test. That is why they refuse to guess where the
servers are: whatever listens on a default port may belong to somebody.
"""

import os
import secrets
from urllib.parse import urlsplit


REDIS_TEST_DATABASE = 15


def _on_server(variable: str, database: str) -> str:
    """
    Return the address of a test database on the server that a variable names
    """
    server = os.environ.get(variable)
    if not server:
        raise RuntimeError(
            f"{variable} is not set. The tests empty the databases they use, so "
            "they only run on servers you name. In the dev stack: just test"
        )
    return urlsplit(server)._replace(path = f"/{database}").geturl()


os.environ["MONGO_URI"] = _on_server("MONGO_URI", f"siem_test_{secrets.token_hex(4)}")
os.environ["REDIS_URL"] = _on_server("REDIS_URL", str(REDIS_TEST_DATABASE))
os.environ["SECRET_KEY"] = secrets.token_hex(32)
os.environ["DEBUG"] = "false"
