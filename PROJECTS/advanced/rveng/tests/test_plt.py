"""
©AngelaMos | 2026
test_plt.py

Tests for the names of imported functions

gate has only a .plt, and gate_hardened has .plt.sec and .plt.got as well. For
layouts that neither of them has, the tests write other stubs into a fixture, or
another size for the stubs into the header of their section.

Tests:
  plt_map() - classic, stripped, and hardened builds, and stubs of other sizes
  resolve_call() - a name for an import, and none for a local function
  _stub_got_slot() - a whole stub, one that is cut off, and one without a jump

Connects to:
  plt.py - the code under test
  elf.py, patch.py - find the stubs in a fixture and overwrite them
"""

import struct

from rveng.engine import patch
from rveng.engine.elf import SH_ENTSIZE, ElfImage
from rveng.engine.plt import _stub_got_slot, plt_map, resolve_call


PUTS = 0x401030
PRINTF = 0x401040
ATOI = 0x401050

PLT_GOT = 0x1060
SHORT_STUB = 8
CXA_FINALIZE_SLOT = 0x3FF8
GMON_START_SLOT = 0x3FE8
LOCAL_SLOT = 0x4008


def _short_stub(address: int, slot: int) -> bytes:
    """
    Make a stub of eight bytes that jumps through a slot of the GOT
    """
    return struct.pack("<2si2s", b"\xff\x25", slot - address - 6, b"\x66\x90")


def _with_entsize(data: bytes, name: str, size: int) -> bytes:
    """
    Write another entry size into the header of a section
    """
    image = ElfImage(data)
    section = image.section(name)
    assert section is not None
    row = image.header.e_shoff + section.index * image.header.e_shentsize
    return patch.apply(data, row + SH_ENTSIZE, struct.pack("<Q", size))


def _with_short_stubs(data: bytes, first: int, second: int) -> ElfImage:
    """
    Fill .plt.got with two short stubs that jump through these slots
    """
    stubs = _short_stub(PLT_GOT, first) + _short_stub(PLT_GOT + SHORT_STUB, second)
    resized = _with_entsize(data, ".plt.got", SHORT_STUB)
    return ElfImage(patch.apply(resized, PLT_GOT, stubs))


def test_plt_map_names_the_three_imports(gate_bytes: bytes):
    image = ElfImage(gate_bytes)
    assert plt_map(image) == {PUTS: "puts", PRINTF: "printf", ATOI: "atoi"}


def test_plt0_stub_is_not_treated_as_an_import(gate_bytes: bytes):
    image = ElfImage(gate_bytes)
    assert 0x401020 not in plt_map(image)


def test_resolve_call_maps_target_to_name(gate_bytes: bytes):
    image = ElfImage(gate_bytes)
    assert resolve_call(image, ATOI) == "atoi"
    assert resolve_call(image, PUTS) == "puts"


def test_resolve_call_returns_none_for_local_target(gate_bytes: bytes):
    image = ElfImage(gate_bytes)
    assert resolve_call(image, 0x401146) is None


def test_plt_resolution_survives_stripping(gate_stripped_bytes: bytes):
    image = ElfImage(gate_stripped_bytes)
    assert plt_map(image) == {PUTS: "puts", PRINTF: "printf", ATOI: "atoi"}


def test_plt_map_names_every_stub_of_a_hardened_build(gate_hardened_bytes: bytes):
    assert plt_map(ElfImage(gate_hardened_bytes)) == {
        PLT_GOT: "__cxa_finalize",
        0x1070: "puts",
        0x1080: "printf",
        0x1090: "atoi"
    }


def test_stubs_are_named_when_the_linker_leaves_out_their_size(gate_bytes: bytes):
    image = ElfImage(_with_entsize(gate_bytes, ".plt", 0))
    assert plt_map(image) == {PUTS: "puts", PRINTF: "printf", ATOI: "atoi"}


def test_short_stubs_are_read_at_their_own_size(gate_hardened_bytes: bytes):
    image = _with_short_stubs(gate_hardened_bytes, CXA_FINALIZE_SLOT, GMON_START_SLOT)
    names = plt_map(image)
    assert names[PLT_GOT] == "__cxa_finalize"
    assert names[PLT_GOT + SHORT_STUB] == "__gmon_start__"


def test_stub_that_jumps_to_local_code_has_no_name(gate_hardened_bytes: bytes):
    image = _with_short_stubs(gate_hardened_bytes, CXA_FINALIZE_SLOT, LOCAL_SLOT)
    assert PLT_GOT + SHORT_STUB not in plt_map(image)


def test_stub_decode_of_classic_entry():
    entry = bytes.fromhex("ff25ca2f0000") + b"\x00" * 10
    assert _stub_got_slot(entry, 0x401030, "<") == 0x404000


def test_stub_decode_tolerates_truncated_jmp_pattern():
    entry = b"\x90" * 11 + b"\xff\x25\x00\x00\x00"
    assert _stub_got_slot(entry, 0x401030, "<") is None


def test_stub_decode_returns_none_without_jmp():
    assert _stub_got_slot(b"\x90" * 16, 0x401030, "<") is None
