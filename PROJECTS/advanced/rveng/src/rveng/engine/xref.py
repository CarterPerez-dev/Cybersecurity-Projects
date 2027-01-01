"""
©AngelaMos | 2026
xref.py

Lists which instruction refers to which address

A reference is a direct call, a direct branch, or the address of data. A call
through a register or a pointer has no target in the instruction, so no call is
listed for it. The API passes the .text section only and finds no references
from other code, such as .init and .plt.

Key exports:
  Reference - from which address to which, and of what kind
  references() - all references of a list of instructions
  xrefs_to() - those to one address
  build_xrefs() - all of them by target, used only by the tests

Connects to:
  disasm.py - Instruction, which already has the targets
  routes.py - answers who refers to an address
"""

from dataclasses import dataclass

from rveng.engine.disasm import CALL, Instruction


KIND_CALL = "call"
KIND_BRANCH = "branch"
KIND_DATA = "data"


@dataclass(frozen = True)
class Reference:
    """
    One cross reference from an instruction to a target address
    """

    from_addr: int
    to_addr: int
    kind: str


def references(instructions: list[Instruction]) -> list[Reference]:
    """
    Every control-flow and data reference the instructions emit
    """
    out = []
    for ins in instructions:
        if ins.branch_target is not None:
            kind = KIND_CALL if ins.operation == CALL else KIND_BRANCH
            out.append(Reference(ins.address, ins.branch_target, kind))
        if ins.rip_target is not None:
            out.append(Reference(ins.address, ins.rip_target, KIND_DATA))
        out.extend(
            Reference(ins.address,
                      target,
                      KIND_DATA) for target in ins.absolute_targets
        )
    return out


def build_xrefs(instructions: list[Instruction]) -> dict[int, list[Reference]]:
    """
    Group every reference by the address it points at
    """
    table: dict[int, list[Reference]] = {}
    for ref in references(instructions):
        table.setdefault(ref.to_addr, []).append(ref)
    return table


def xrefs_to(instructions: list[Instruction], target: int) -> list[Reference]:
    """
    Every reference that points at target
    """
    return [ref for ref in references(instructions) if ref.to_addr == target]
