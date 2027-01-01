"""
©AngelaMos | 2026
test_cfg.py

Tests for the control-flow graph

check() from the fixture gate has to give a diamond of four blocks. The other
graphs come from short pieces of machine code: a switch that was built with
-fcf-protection, a function with a repz ret in the middle, and a loop.

Tests:
  build_cfg() - blocks and edges for check(), a switch, a repz ret, and a loop

Connects to:
  cfg.py - the code under test
  disasm.py, elf.py - turn the fixture and the pieces into instructions
"""

from rveng.engine.cfg import (
    EDGE_FALLTHROUGH,
    EDGE_JUMP,
    EDGE_TAKEN,
    ControlFlowGraph,
    build_cfg,
)
from rveng.engine.disasm import disassemble, disassemble_symbol
from rveng.engine.elf import ElfImage


B0 = 0x401146
B1 = 0x401156
B2 = 0x40115D
B3 = 0x401162

SWITCH = 0x401106
SWITCH_JUMP = 0x401138
SWITCH_FIRST_CASE = 0x40113B
SWITCH_WITH_CF_PROTECTION = bytes.fromhex(
    "f30f1efa554889e5897dfc837dfc0477478b45fc488d148500000000488d05db"
    "0e00008b04024898488d15cf0e00004801d03effe0b80a000000eb21b8150000"
    "00eb1ab823000000eb13b830000000eb0cb83b000000eb05b8000000005dc3"
)
EARLY_REPZ_RET = bytes.fromhex("7502f3c331c0c3")
COUNTDOWN = bytes.fromhex("31c0ffc0e2fcc3")


def _check_cfg(gate_bytes: bytes) -> ControlFlowGraph:
    """
    Build the graph of check() in the fixture gate
    """
    image = ElfImage(gate_bytes)
    symbol = image.symbol("check")
    assert symbol is not None
    return build_cfg(disassemble_symbol(image, symbol))


def test_check_has_four_basic_blocks(gate_bytes: bytes):
    cfg = _check_cfg(gate_bytes)
    assert [b.start for b in cfg.blocks] == [B0, B1, B2, B3]


def test_check_block_zero_ends_at_the_gate_jne(gate_bytes: bytes):
    cfg = _check_cfg(gate_bytes)
    assert cfg.blocks[0].end == 0x401154


def test_check_cfg_is_a_diamond(gate_bytes: bytes):
    cfg = _check_cfg(gate_bytes)
    edges = {(e.src, e.dst, e.kind) for e in cfg.edges}
    assert edges == {
        (B0,
         B2,
         EDGE_TAKEN),
        (B0,
         B1,
         EDGE_FALLTHROUGH),
        (B1,
         B3,
         EDGE_JUMP),
        (B2,
         B3,
         EDGE_FALLTHROUGH),
    }


def test_terminal_block_has_no_out_edges(gate_bytes: bytes):
    cfg = _check_cfg(gate_bytes)
    assert all(e.src != B3 for e in cfg.edges)


def test_notrack_jump_of_a_switch_ends_its_block():
    cfg = build_cfg(disassemble(SWITCH_WITH_CF_PROTECTION, SWITCH))
    block = next(b for b in cfg.blocks if SWITCH_JUMP in b.instructions)
    assert block.end == SWITCH_JUMP
    assert SWITCH_FIRST_CASE in [b.start for b in cfg.blocks]
    assert [e for e in cfg.edges if e.src == block.start] == []


def test_ret_with_a_prefix_has_no_out_edges():
    cfg = build_cfg(disassemble(EARLY_REPZ_RET))
    edges = {(e.src, e.dst, e.kind) for e in cfg.edges}
    assert edges == {(0, 4, EDGE_TAKEN), (0, 2, EDGE_FALLTHROUGH)}


def test_loop_instruction_branches_back_and_falls_through():
    cfg = build_cfg(disassemble(COUNTDOWN))
    edges = {(e.src, e.dst, e.kind) for e in cfg.edges}
    assert edges == {
        (0,
         2,
         EDGE_FALLTHROUGH),
        (2,
         2,
         EDGE_TAKEN),
        (2,
         6,
         EDGE_FALLTHROUGH),
    }
