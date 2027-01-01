"""
©AngelaMos | 2026
disasm.py

Decodes x86-64 code with capstone and notes what each instruction refers to

capstone stops at the first bytes that it cannot decode, so a listing may end
before the code does, without an error. It also writes prefixes into the
mnemonic, as in notrack jmp, so what an instruction does is read from
Instruction.operation. A number in the code counts as an address only if it lies
in a loaded section of a file with fixed addresses.

Key exports:
  Instruction - one instruction with its constant and its targets
  disassemble(), disassemble_text() - decode a piece of code, or all of .text
  disassemble_symbol(), disassemble_at() - a function by symbol or by address
  find_gate() - the first comparison with a constant, used only by the tests

Connects to:
  elf.py - ElfImage, Section, and Symbol
  cfg.py, xref.py, discover.py - work on the decoded instructions
  routes.py - returns listings
"""

from dataclasses import dataclass

from capstone import (
    CS_ARCH_X86,
    CS_GRP_BRANCH_RELATIVE,
    CS_MODE_64,
    CS_OPT_SYNTAX_INTEL,
    Cs,
    CsInsn,
)
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

from rveng.engine.elf import ElfImage, Section, Symbol


CALL = "call"
JMP = "jmp"
RET = "ret"
CALL_JUMP = frozenset({CALL, JMP})
COMPARISONS = frozenset({"cmp", "test"})


@dataclass(frozen = True)
class Instruction:
    """
    One decoded x86-64 instruction with teaching annotation
    """

    address: int
    mnemonic: str
    op_str: str
    raw: bytes
    immediate: int | None
    branch_target: int | None = None
    rip_target: int | None = None
    absolute_targets: tuple[int, ...] = ()

    @property
    def size(self) -> int:
        return len(self.raw)

    @property
    def operation(self) -> str:
        """
        The mnemonic without a prefix such as bnd, notrack or repz
        """
        return self.mnemonic.split()[-1]

    @property
    def is_compare(self) -> bool:
        """
        Whether it is a cmp or a test
        """
        return self.operation in COMPARISONS

    @property
    def is_conditional_branch(self) -> bool:
        """
        Whether it either jumps to its target or goes on with what follows
        """
        return self.branch_target is not None and self.operation not in CALL_JUMP

    @property
    def is_flow(self) -> bool:
        """
        Whether it is a call or a jump of any kind
        """
        return self.is_conditional_branch or self.operation in CALL_JUMP

    def render(self) -> str:
        """
        Write the address and the instruction as one line
        """
        return f"{self.address:x}: {self.mnemonic} {self.op_str}".rstrip()


def _new_engine() -> Cs:
    """
    Set capstone up for 64-bit code, Intel syntax, and details on operands
    """
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.syntax = CS_OPT_SYNTAX_INTEL
    md.detail = True
    return md


def _immediate(ins: CsInsn) -> int | None:
    """
    Return the constant among the operands, the last one if there are several
    """
    value: int | None = None
    for operand in ins.operands:
        if operand.type == X86_OP_IMM:
            value = operand.imm
    return value


def _rip_target(ins: CsInsn) -> int | None:
    """
    Work out the address that an operand relative to rip stands for
    """
    for operand in ins.operands:
        if operand.type == X86_OP_MEM and operand.mem.base == X86_REG_RIP:
            target: int = ins.address + ins.size + operand.mem.disp
            return target
    return None


def _absolute_targets(ins: CsInsn, image: ElfImage | None) -> tuple[int, ...]:
    """
    Pick out the operands that are whole addresses in this image
    """
    if image is None:
        return ()
    values = []
    for operand in ins.operands:
        if operand.type == X86_OP_IMM and not ins.group(CS_GRP_BRANCH_RELATIVE):
            values.append(operand.imm)
        elif operand.type == X86_OP_MEM and operand.mem.base != X86_REG_RIP:
            values.append(operand.mem.disp)
    return tuple(value for value in values if image.is_fixed_address(value))


def disassemble(code: bytes,
                base: int = 0,
                image: ElfImage | None = None) -> list[Instruction]:
    """
    Decode a byte range into annotated instructions at virtual base

    Absolute targets need the image, because only its sections can tell an
    address from any other number
    """
    md = _new_engine()
    out = []
    for ins in md.disasm(code, base):
        imm = _immediate(ins)
        relative = ins.group(CS_GRP_BRANCH_RELATIVE)
        out.append(
            Instruction(
                address = ins.address,
                mnemonic = ins.mnemonic,
                op_str = ins.op_str,
                raw = bytes(ins.bytes),
                immediate = None if relative else imm,
                branch_target = imm if relative else None,
                rip_target = _rip_target(ins),
                absolute_targets = _absolute_targets(ins,
                                                     image),
            )
        )
    return out


def disassemble_text(image: ElfImage) -> list[Instruction]:
    """
    Disassemble the whole .text section for whole-binary analysis
    """
    section = image.section(".text")
    if section is None:
        return []
    return disassemble(section.file_bytes(image.data), section.addr, image)


def _section_at(image: ElfImage, vaddr: int) -> Section | None:
    """
    Find the section that holds an address and has bytes in the file
    """
    for section in image.sections:
        if section.addr == 0 or section.is_nobits:
            continue
        if section.addr <= vaddr < section.addr + section.size:
            return section
    return None


def disassemble_at(image: ElfImage,
                   vaddr: int,
                   max_bytes: int = 4096) -> list[Instruction]:
    """
    Disassemble from a raw virtual address until the first ret
    """
    section = _section_at(image, vaddr)
    if section is None:
        raise ValueError("address is not in a mapped section")
    start = vaddr - section.addr + section.offset
    end = min(start + max_bytes, section.offset + section.size)
    out = []
    for ins in disassemble(image.data[start : end], vaddr, image):
        out.append(ins)
        if ins.operation == RET:
            break
    return out


def disassemble_symbol(image: ElfImage, symbol: Symbol) -> list[Instruction]:
    """
    Disassemble one function symbol from its owning in-file section
    """
    shndx = symbol.shndx
    if shndx <= 0 or shndx >= len(image.sections):
        raise ValueError("symbol is not defined in an in-file section")
    section = image.sections[shndx]
    body = section.file_bytes(image.data)
    start = symbol.value - section.addr
    end = start + symbol.size
    if start < 0 or end > len(body):
        raise ValueError("symbol has no bytes in the file")
    return disassemble(body[start : end], symbol.value, image)


def find_gate(instructions: list[Instruction]) -> Instruction | None:
    """
    Return the first comparison instruction that carries an immediate
    """
    for ins in instructions:
        if ins.is_compare and ins.immediate is not None:
            return ins
    return None
