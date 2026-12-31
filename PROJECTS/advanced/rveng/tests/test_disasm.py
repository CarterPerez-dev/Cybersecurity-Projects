"""
©AngelaMos | 2026
test_disasm.py

Tests for the disassembler

EXPECTED has the ten instructions of check(), which were compared with objdump.
Every branch in BRANCHES_TO_THEMSELVES jumps to its own address, so one expected
target fits all of them. A symbol whose bytes are not in the file has to be
refused, because something else lies at its offset.

Tests:
  disassemble() - check() as in objdump, and the target of each kind of branch
  disassemble_symbol() - a function, and symbols without bytes in the file
  disassemble_text() - nothing if .text is not stored in the file
  find_gate() - the comparison with 1337

Connects to:
  disasm.py - the code under test
  elf.py - ElfImage, and a made-up Symbol in .bss
  patch.py - turns .text into a section without bytes
"""

import struct

import pytest
from rveng.engine import disasm, elf, patch


CHECK = 0x401146
BRANCHES_TO_THEMSELVES = {
    "jne": ("75fe",
            True),
    "loop": ("e2fe",
             True),
    "loope": ("e1fe",
              True),
    "loopne": ("e0fe",
               True),
    "jrcxz": ("e3fe",
              True),
    "jecxz": ("67e3fd",
              True),
    "jmp": ("ebfe",
            False),
    "bnd jmp": ("f2e9faffffff",
                False),
    "bnd call": ("f2e8faffffff",
                 False),
}

CHECK_BYTES = bytes.fromhex(
    "554889e5897dfc817dfc390500007507"
    "b80100000 0eb05b80000000 05dc3".replace(" ",
                                             "")
)

EXPECTED = [
    (0x401146,
     "push",
     "rbp"),
    (0x401147,
     "mov",
     "rbp, rsp"),
    (0x40114A,
     "mov",
     "dword ptr [rbp - 4], edi"),
    (0x40114D,
     "cmp",
     "dword ptr [rbp - 4], 0x539"),
    (0x401154,
     "jne",
     "0x40115d"),
    (0x401156,
     "mov",
     "eax, 1"),
    (0x40115B,
     "jmp",
     "0x401162"),
    (0x40115D,
     "mov",
     "eax, 0"),
    (0x401162,
     "pop",
     "rbp"),
    (0x401163,
     "ret",
     ""),
]


def test_matches_objdump_instruction_for_instruction():
    got = disasm.disassemble(CHECK_BYTES, 0x401146)
    assert [(i.address, i.mnemonic, i.op_str) for i in got] == EXPECTED


def test_gate_immediate_is_1337():
    got = disasm.disassemble(CHECK_BYTES, 0x401146)
    gate = disasm.find_gate(got)
    assert gate is not None
    assert gate.mnemonic == "cmp"
    assert gate.immediate == 1337
    assert gate.address == 0x40114D


def test_conditional_branch_flagged():
    got = disasm.disassemble(CHECK_BYTES, 0x401146)
    jne = next(i for i in got if i.mnemonic == "jne")
    assert jne.is_conditional_branch
    assert jne.is_flow


@pytest.mark.parametrize("mnemonic", BRANCHES_TO_THEMSELVES)
def test_relative_branch_has_a_target_and_no_immediate(mnemonic: str):
    code, conditional = BRANCHES_TO_THEMSELVES[mnemonic]
    branch = disasm.disassemble(bytes.fromhex(code), CHECK)[0]
    assert branch.mnemonic == mnemonic
    assert (branch.branch_target, branch.immediate) == (CHECK, None)
    assert branch.is_conditional_branch is conditional
    assert branch.is_flow


def test_disassemble_symbol_from_image(gate_bytes: bytes):
    image = elf.ElfImage(gate_bytes)
    check = image.symbol("check")
    assert check is not None
    got = disasm.disassemble_symbol(image, check)
    gate = disasm.find_gate(got)
    assert got[0].address == 0x401146
    assert gate is not None
    assert gate.immediate == 1337
    assert got[-1].mnemonic == "ret"


def test_variable_in_bss_is_refused_instead_of_decoded(gate_bytes: bytes):
    image = elf.ElfImage(gate_bytes)
    bss = image.section(".bss")
    assert bss is not None
    table = elf.Symbol(
        name = "table",
        value = bss.addr,
        size = bss.size,
        type = 1,
        bind = elf.STB_GLOBAL,
        shndx = bss.index
    )
    with pytest.raises(ValueError, match = "no bytes in the file"):
        disasm.disassemble_symbol(image, table)


def test_code_that_a_debug_file_leaves_out_is_not_decoded(gate_bytes: bytes):
    image = elf.ElfImage(gate_bytes)
    text, check = image.section(".text"), image.symbol("check")
    assert text is not None
    assert check is not None
    row = image.header.e_shoff + text.index * image.header.e_shentsize
    nobits = struct.pack("<I", elf.SHT_NOBITS)
    debug_file = elf.ElfImage(patch.apply(gate_bytes, row + elf.SH_TYPE, nobits))
    assert disasm.disassemble_text(debug_file) == []
    with pytest.raises(ValueError, match = "no bytes in the file"):
        disasm.disassemble_symbol(debug_file, check)
