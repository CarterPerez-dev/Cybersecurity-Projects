"""
©AngelaMos | 2026
__init__.py

Sets the environment before any test imports the app

config.py reads its settings on import and fails without SURREAL_PASSWORD. The
URL mem:// selects the SurrealDB engine that is built into the SDK, so no server
is needed. Values that are already set are kept, except for ENV.

Connects to:
  config.py - reads these variables
  conftest.py - prepares the built-in engine for the tests
"""

import os


os.environ["ENV"] = "testing"
for name, value in {
    "POSTGRES_PASSWORD": "unused",
    "SURREAL_PASSWORD": "unused",
    "SURREAL_URL": "mem://",
}.items():
    os.environ.setdefault(name, value)
