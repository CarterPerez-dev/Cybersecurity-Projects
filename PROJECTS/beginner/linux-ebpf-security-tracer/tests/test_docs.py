"""
©AngelaMos | 2026
test_docs.py

Tests that learn/ describes the event record as the code has it

A field that is new in the record breaks these tests until the listings and the
table in learn/ have it too.

Tests:
  03-IMPLEMENTATION.md - Shows the struct event and the RawEvent in use
  02-ARCHITECTURE.md - Lists every field, with sizes that add up to the record

Connects to:
  common.c - the struct that the probes fill
  processor.py - RawEvent
  config.py - sizes that the listing of RawEvent refers to
"""
from __future__ import annotations

import ctypes
import re
from pathlib import Path

from src import config
from src.processor import RawEvent


LEARN_DIR = Path(__file__).parent.parent / "learn"

C_STRUCT = re.compile(r"struct event \{.*?\n\};", re.DOTALL)
PYTHON_CLASS = re.compile(r"```python\n(class RawEvent.*?)```", re.DOTALL)
FIELD_ROW = re.compile(r"^\| (\w+) \| (?:\S+ )?\| (\d+) \|", re.MULTILINE)


class TestEventLayout:
    """
    Tests for the event record as learn/ describes it
    """
    def test_listings_are_the_code_in_use(self):
        """
        Shows the struct the probes fill and the class that reads it
        """
        walkthrough = (LEARN_DIR / "03-IMPLEMENTATION.md").read_text()
        names = {"ctypes": ctypes, **vars(config)}
        exec(PYTHON_CLASS.search(walkthrough)[1], names)

        common = (config.EBPF_DIR / "common.c").read_text()
        assert C_STRUCT.search(walkthrough)[0] in common
        assert names["RawEvent"]._fields_ == RawEvent._fields_

    def test_table_accounts_for_every_byte(self):
        """
        Lists each field with its size and adds up to the whole record
        """
        architecture = (LEARN_DIR / "02-ARCHITECTURE.md").read_text()
        rows = {name: int(size) for name, size in FIELD_ROW.findall(architecture)}
        fields = {name: getattr(RawEvent, name).size for name, _ in RawEvent._fields_}
        record = ctypes.sizeof(RawEvent)

        assert fields.items() <= rows.items()
        assert sum(rows.values()) == record
        assert f"| **Total** | | **{record}** |" in architecture
