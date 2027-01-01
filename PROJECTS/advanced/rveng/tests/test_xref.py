"""
©AngelaMos | 2026
test_xref.py

Tests for cross references

Most of them ask what refers to a known address in the fixture gate. A number
that only looks like an address must not count as one, such as the compared 1337
or the distance in an operand that is relative to rip.

Tests:
  xrefs_to() - who calls check(), passes main() on, or loads the flag and .bss
  references() - every relative branch, and addresses that are written out
  build_xrefs() - the references by target

Connects to:
  xref.py - the code under test
  disasm.py, elf.py - decode the fixture and the single instructions
"""

import pytest
from rveng.engine.disasm import disassemble, disassemble_text
from rveng.engine.elf import ElfImage
from rveng.engine.xref import Reference, build_xrefs, references, xrefs_to


CHECK = 0x401146
MAIN = 0x401164
FLAG = 0x402004
BSS = 0x404028
MAIN_CALLS_CHECK = 0x4011A6
MAIN_LEA_FLAG = 0x401173
START_PASSES_MAIN = 0x401074
CLONES_LOAD_BSS = 0x4010A0

ABSOLUTE_LOADS = {
    "mov qword ptr [rbp - 0x10], 0x402004": "48c745f004204000",
    "mov eax, dword ptr [rax*4 + 0x402004]": "8b048504204000",
}
LEA_RIP_PLUS_FLAG = bytes.fromhex("488d0504204000")


def test_rip_relative_resolves_to_flag_string(gate_bytes: bytes):
    image = ElfImage(gate_bytes)
    by_addr = {i.address: i for i in disassemble_text(image)}
    assert by_addr[MAIN_LEA_FLAG].rip_target == FLAG


def test_xref_finds_caller_of_check(gate_bytes: bytes):
    image = ElfImage(gate_bytes)
    refs = xrefs_to(disassemble_text(image), CHECK)
    assert refs == [Reference(MAIN_CALLS_CHECK, CHECK, "call")]


@pytest.mark.parametrize(
    "code, kind",
    [("f2e8faffffff",
      "call"),
     ("f2e9faffffff",
      "branch"),
     ("e2fe",
      "branch")],
    ids = ["bnd call",
           "bnd jmp",
           "loop"]
)
def test_every_relative_branch_is_a_reference(code: str, kind: str):
    refs = references(disassemble(bytes.fromhex(code), CHECK))
    assert refs == [Reference(CHECK, CHECK, kind)]


def test_xref_finds_data_reference_to_flag(gate_bytes: bytes):
    image = ElfImage(gate_bytes)
    refs = xrefs_to(disassemble_text(image), FLAG)
    assert any(r.from_addr == MAIN_LEA_FLAG and r.kind == "data" for r in refs)


def test_xref_finds_who_passes_the_address_of_main(gate_bytes: bytes):
    refs = xrefs_to(disassemble_text(ElfImage(gate_bytes)), MAIN)
    assert refs == [Reference(START_PASSES_MAIN, MAIN, "data")]


def test_xref_finds_the_address_of_a_variable_without_file_bytes(gate_bytes: bytes):
    refs = xrefs_to(disassemble_text(ElfImage(gate_bytes)), BSS)
    assert Reference(CLONES_LOAD_BSS, BSS, "data") in refs


@pytest.mark.parametrize("code", ABSOLUTE_LOADS.values(), ids = ABSOLUTE_LOADS.keys())
def test_absolute_address_is_a_data_reference(gate_bytes: bytes, code: str):
    loaded = disassemble(bytes.fromhex(code), CHECK, ElfImage(gate_bytes))
    assert references(loaded) == [Reference(CHECK, FLAG, "data")]


def test_rip_displacement_is_not_an_address(gate_bytes: bytes):
    loaded = disassemble(LEA_RIP_PLUS_FLAG, CHECK, ElfImage(gate_bytes))
    target = CHECK + len(LEA_RIP_PLUS_FLAG) + FLAG
    assert references(loaded) == [Reference(CHECK, target, "data")]


@pytest.mark.parametrize("number", [1, 1337])
@pytest.mark.parametrize("sample", ["gate_bytes", "gate_hardened_bytes"])
def test_compared_number_is_not_a_reference(
    request: pytest.FixtureRequest,
    sample: str,
    number: int
):
    image = ElfImage(request.getfixturevalue(sample))
    assert xrefs_to(disassemble_text(image), number) == []


def test_build_xrefs_groups_by_target(gate_bytes: bytes):
    image = ElfImage(gate_bytes)
    table = build_xrefs(disassemble_text(image))
    assert CHECK in table
    assert FLAG in table
