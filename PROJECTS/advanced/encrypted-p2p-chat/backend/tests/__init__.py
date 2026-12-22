"""
©AngelaMos | 2026
__init__.py
"""

import os


os.environ["ENV"] = "testing"
for name, value in {
    "POSTGRES_PASSWORD": "unused",
    "SURREAL_PASSWORD": "unused",
    "SURREAL_URL": "mem://",
}.items():
    os.environ.setdefault(name, value)
