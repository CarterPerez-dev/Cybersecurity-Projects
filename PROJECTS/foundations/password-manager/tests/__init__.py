"""
©AngelaMos | 2026
__init__.py

Why this file exists even though it is empty

────────────────────────────────────────────────────────────────────
The one-sentence version
────────────────────────────────────────────────────────────────────
The mere PRESENCE of a file named `__init__.py` makes a folder a
regular Python package, and pytest looks for exactly that when it
decides where imports should start. The file does not need to contain
anything

────────────────────────────────────────────────────────────────────
Why THIS one is empty (and the src one is not)
────────────────────────────────────────────────────────────────────
Two folders in this project both have `__init__.py`, but they use
it for different jobs

  src/password_manager/__init__.py
      Has CODE inside. It re-exports the most useful classes so
      callers can write `from password_manager import UnlockedVault`
      instead of digging into submodules. This is the package's
      front door

  tests/__init__.py   <-- you are here, and it is EMPTY
      Has no code. It exists only as a MARKER for pytest. That
      matters because some test files do this

          from tests.conftest import TEST_KDF_PARAMETERS

      Python can only find `tests` if the folder that CONTAINS it,
      our project folder, is on the import path. pytest arranges
      that for us, and this file tells it how. It climbs up from a
      test file until it reaches a folder without an `__init__.py`,
      and puts that folder on the path. Without this file it would
      stop one step too early, in `tests/` itself, and the line above
      would fail with "No module named 'tests'". The header docstring
      is the only content; everything else is silence

────────────────────────────────────────────────────────────────────
Takeaway
────────────────────────────────────────────────────────────────────
`__init__.py` is dual-purpose

  EXISTENCE  → "this folder is a regular package"   (even when empty)
  CONTENTS   → optional code that runs on first import (re-exports,
               version constants, etc.)

Python itself is relaxed about a missing one. It imports from the
folder anyway and calls it a "namespace package". The surprises come
from the tools around it, and from names that nobody defined. The
docstring in src/password_manager/__init__.py shows an example
"""
