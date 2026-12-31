"""
©AngelaMos | 2026
discover.py

Finds functions in a binary that has no symbol table

Looks for the bytes of push rbp and mov rbp, rsp, with or without an endbr64 in
front. gcc -O0 begins every C function with them, but optimized code does not,
so its functions are missed. Where execution runs on into a match, it is the
middle of a function and is left out. That is no longer known behind bytes that
capstone cannot decode, so in the rest of such a section every match is listed.

Key exports:
  discover_functions() - every function it finds, sorted by address
  DiscoveredFunction - the address, the section, and a label such as sub_401146

Connects to:
  elf.py - ElfImage and SHF_EXECINSTR
  disasm.py - disassemble(), for the instructions before a match
  routes.py - returns the list with the other parts of the ELF view
"""

import re
from dataclasses import dataclass

from rveng.engine.disasm import disassemble
from rveng.engine.elf import SHF_EXECINSTR, ElfImage


ENDBR64 = b"\xf3\x0f\x1e\xfa"
PROLOGUE = b"\x55\x48\x89\xe5"
ENTRY = re.compile(b"(?:" + re.escape(ENDBR64) + b")?" + re.escape(PROLOGUE))
MAY_NOT_RETURN = frozenset({"call", "syscall", "int"})
ENDS_OR_PADS = MAY_NOT_RETURN | {"ret", "jmp", "hlt", "ud2", "int3", "nop"}


@dataclass(frozen = True)
class DiscoveredFunction:
    """
    A candidate function entry found without a symbol table
    """

    address: int
    section: str

    @property
    def label(self) -> str:
        """
        A name made from the address, because the real one is not in the file
        """
        return f"sub_{self.address:x}"


def _run_into(blob: bytes, base: int) -> set[int]:
    """
    Addresses that execution can reach from the instruction just before them

    A call and a system call count as endings, because the last thing a function
    does may be one that never returns
    """
    return {
        ins.address + ins.size
        for ins in disassemble(blob, base)
        if ins.operation not in ENDS_OR_PADS
    }


def discover_functions(image: ElfImage) -> list[DiscoveredFunction]:
    """
    Find function entries by scanning executable sections for the prologue

    A prologue that execution runs into is the middle of a function
    """
    found = []
    for section in image.sections:
        if section.is_nobits or not section.flags & SHF_EXECINSTR:
            continue
        blob = section.file_bytes(image.data)
        middles = _run_into(blob, section.addr)
        for match in ENTRY.finditer(blob):
            address = section.addr + match.start()
            if address not in middles:
                found.append(
                    DiscoveredFunction(address = address,
                                       section = section.name)
                )
    return sorted(found, key = lambda f: f.address)
