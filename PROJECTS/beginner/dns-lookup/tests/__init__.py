"""
ⒸAngelaMos | 2026
__init__.py

Test suite for DNS Lookup CLI

Rich looks at the terminal once, when dnslookup creates its consoles on import.
A dumb terminal has no color and no cursor control, so the captured output is
plain text on every machine, even with FORCE_COLOR set or under pytest -s. It
is set here because pytest imports this package before anything inside it.
"""

import os


os.environ["TERM"] = "dumb"
