"""
©AngelaMos | 2026
cfg.py

Splits a function into basic blocks and connects them

A block ends with a jump or a ret, or right before an instruction that a jump
leads to. A call does not end one, because execution comes back from it. No edge
leads out of the function, and none to a target that is not in the instruction,
as in the jmp rax of a switch. The kinds of edges are also the names of classes
in CfgPane.module.scss, and no test compares the two.

Key exports:
  build_cfg() - the graph of one function, from its instructions
  ControlFlowGraph, BasicBlock, Edge - the graph and what it is made of
  EDGE_TAKEN, EDGE_FALLTHROUGH, EDGE_JUMP - the kinds of edges

Connects to:
  disasm.py - Instruction
  routes.py - returns the graph
  CfgPane.module.scss - a style for each kind of edge
"""

from dataclasses import dataclass

from rveng.engine.disasm import JMP, RET, Instruction


EDGE_TAKEN = "taken"
EDGE_FALLTHROUGH = "fallthrough"
EDGE_JUMP = "jump"


@dataclass(frozen = True)
class BasicBlock:
    """
    A straight run of instructions with a single entry and single exit
    """

    start: int
    end: int
    instructions: tuple[int, ...]


@dataclass(frozen = True)
class Edge:
    """
    A control-flow edge between two basic blocks, keyed by their starts
    """

    src: int
    dst: int
    kind: str


@dataclass(frozen = True)
class ControlFlowGraph:
    """
    The basic blocks and edges of a single function
    """

    blocks: list[BasicBlock]
    edges: list[Edge]


def _is_terminator(ins: Instruction) -> bool:
    """
    Whether a basic block ends with this instruction
    """
    return ins.is_conditional_branch or ins.operation in {JMP, RET}


def _leaders(instructions: list[Instruction], within: set[int]) -> list[int]:
    """
    Find the address of every instruction that begins a basic block
    """
    addrs = [i.address for i in instructions]
    leaders = {addrs[0]}
    for idx, ins in enumerate(instructions):
        if not _is_terminator(ins):
            continue
        if idx + 1 < len(instructions):
            leaders.add(addrs[idx + 1])
        if ins.branch_target is not None and ins.branch_target in within:
            leaders.add(ins.branch_target)
    return sorted(leaders)


def build_cfg(instructions: list[Instruction]) -> ControlFlowGraph:
    """
    Split a function's instructions into basic blocks and connect them
    """
    if not instructions:
        return ControlFlowGraph([], [])

    addrs = [i.address for i in instructions]
    by_addr = {i.address: i for i in instructions}
    within = set(addrs)
    starts = _leaders(instructions, within)

    blocks = []
    for pos, start in enumerate(starts):
        stop = starts[pos + 1] if pos + 1 < len(starts) else None
        body = tuple(a for a in addrs if a >= start and (stop is None or a < stop))
        blocks.append(BasicBlock(start = start, end = body[-1], instructions = body))

    block_starts = [b.start for b in blocks]
    edges = []
    for pos, block in enumerate(blocks):
        last = by_addr[block.end]
        following = block_starts[pos + 1] if pos + 1 < len(blocks) else None
        if last.operation == RET:
            continue
        if last.is_conditional_branch:
            if last.branch_target in within:
                edges.append(Edge(block.start, last.branch_target, EDGE_TAKEN))
            if following is not None:
                edges.append(Edge(block.start, following, EDGE_FALLTHROUGH))
        elif last.operation == JMP:
            if last.branch_target in within:
                edges.append(Edge(block.start, last.branch_target, EDGE_JUMP))
        elif following is not None:
            edges.append(Edge(block.start, following, EDGE_FALLTHROUGH))

    return ControlFlowGraph(blocks, edges)
