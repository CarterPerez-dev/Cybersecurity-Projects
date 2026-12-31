"""
©AngelaMos | 2026
test_discover.py

Tests for finding functions without a symbol table

Most of them write another ending into check(), right in front of main(). If the
ending stops there or never returns, main() has to be found. If it runs on into
main(), that cannot be the start of a function, and only check() may be found.

Tests:
  discover_functions() - stripped and hardened builds, endings, false matches
  label - made from the address
  disassemble_at() - starts at a discovered address and stops at the ret

Connects to:
  discover.py - the code under test
  disasm.py, xref.py - listings, and who calls what was found
  patch.py, elf.py - write the endings into the fixture and read it
"""

import pytest
from rveng.engine import patch
from rveng.engine.disasm import disassemble_at, disassemble_text, find_gate
from rveng.engine.discover import discover_functions
from rveng.engine.elf import ElfImage
from rveng.engine.xref import xrefs_to


CHECK = 0x401146
MAIN = 0x401164
CHECK_TAIL_OFFSET = 0x115D
CHECK_TAIL_SIZE = 7
NOP = b"\x90"

ENDINGS = {
    "ret": "c3",
    "repz ret": "f3c3",
    "bnd ret": "f2c3",
    "tail call": "e900000000",
    "call that never returns": "e800000000",
    "syscall that never returns": "0f05",
    "int 0x80 that never returns": "cd80",
    "hlt": "f4",
    "ud2": "0f0b",
    "int3": "cc",
    "padding": "c36690",
}


def _entries(data: bytes) -> list[int]:
    """
    List the addresses of the functions that are found in a file
    """
    return [f.address for f in discover_functions(ElfImage(data))]


def _with_check_ending_in(data: bytes, code: str) -> bytes:
    """
    Replace the last bytes of check() with NOPs and this code
    """
    tail = bytes.fromhex(code).rjust(CHECK_TAIL_SIZE, NOP)
    return patch.apply(data, CHECK_TAIL_OFFSET, tail)


def test_prologue_scan_finds_only_check_and_main(gate_stripped_bytes: bytes):
    assert _entries(gate_stripped_bytes) == [CHECK, MAIN]


def test_hardened_functions_start_at_their_endbr64(gate_hardened_bytes: bytes):
    image = ElfImage(gate_hardened_bytes)
    check, main = image.symbol("check"), image.symbol("main")
    assert check is not None
    assert main is not None
    assert _entries(gate_hardened_bytes) == [check.value, main.value]
    callers = xrefs_to(disassemble_text(image), check.value)
    assert [ref.kind for ref in callers] == ["call"]


@pytest.mark.parametrize("code", ENDINGS.values(), ids = ENDINGS.keys())
def test_function_is_found_after_any_ending(gate_bytes: bytes, code: str):
    assert _entries(_with_check_ending_in(gate_bytes, code)) == [CHECK, MAIN]


@pytest.mark.parametrize("code", ["7500", "31c0"], ids = ["jne", "xor"])
def test_prologue_that_code_runs_into_is_not_an_entry(gate_bytes: bytes, code: str):
    assert _entries(_with_check_ending_in(gate_bytes, code)) == [CHECK]


def test_discovered_function_has_an_address_label(gate_stripped_bytes: bytes):
    image = ElfImage(gate_stripped_bytes)
    functions = discover_functions(image)
    check = next(f for f in functions if f.address == CHECK)
    assert check.label == "sub_401146"


def test_disassemble_at_recovers_the_gate_without_symbols(gate_stripped_bytes: bytes):
    image = ElfImage(gate_stripped_bytes)
    instructions = disassemble_at(image, CHECK)
    assert instructions[-1].mnemonic == "ret"
    gate = find_gate(instructions)
    assert gate is not None
    assert gate.immediate == 1337


@pytest.mark.parametrize("ending", ["ret", "repz ret", "bnd ret"])
def test_listing_by_address_stops_at_the_end_of_the_function(
    gate_bytes: bytes,
    ending: str
):
    image = ElfImage(_with_check_ending_in(gate_bytes, ENDINGS[ending]))
    last = disassemble_at(image, CHECK)[-1]
    assert last.mnemonic == ending
    assert last.address + last.size == MAIN
