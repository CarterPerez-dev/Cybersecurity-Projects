"""
©AngelaMos | 2026
plt.py

Finds out which imported function a PLT stub stands for

A call into a library goes to a stub, and the stub jumps through a slot of the
GOT. The relocation of that slot says which symbol belongs there. strip leaves
all of these tables in the file, so a stripped binary still names its imports. A
statically linked one has no dynamic symbols, and plt_map() is empty for it.

Key exports:
  plt_map() - the name of the import for the address of each stub
  resolve_call() - the name for one address, used only by the tests

Connects to:
  elf.py - ElfImage and read_int()
  routes.py - puts the names into a listing
"""

from rveng.engine.elf import ElfImage, read_int


DYNSYM = ".dynsym"
DYNSTR = ".dynstr"
RELOCATION_SECTIONS = frozenset({".rela.plt", ".rela.dyn"})
STUB_SECTIONS = frozenset({".plt", ".plt.sec", ".plt.got"})

SYM_ENTRY = 24
SYM_NAME = 0x00

RELA_ENTRY = 24
RELA_OFFSET = 0x00
RELA_INFO = 0x08
NO_SYMBOL = 0

PLT_ENTRY = 16
JMP_RIP = b"\xff\x25"
JMP_RIP_LEN = 6


def _cstring(blob: bytes, offset: int) -> str:
    """
    Read the text from offset up to the next zero byte
    """
    end = blob.find(b"\x00", offset)
    if end == -1:
        end = len(blob)
    return blob[offset : end].decode("utf-8", "replace")


def _dynamic_names(image: ElfImage) -> list[str]:
    """
    List the names of the dynamic symbols in the order of their table
    """
    dynsym = image.section(DYNSYM)
    dynstr = image.section(DYNSTR)
    if dynsym is None or dynstr is None or dynsym.entsize == 0:
        return []
    names = dynstr.file_bytes(image.data)
    body = dynsym.file_bytes(image.data)
    en = image.header.endian
    out = []
    for base in range(0, len(body) - SYM_ENTRY + 1, SYM_ENTRY):
        name_off = read_int(en + "I", body, base + SYM_NAME)
        out.append(_cstring(names, name_off))
    return out


def _got_to_name(image: ElfImage, names: list[str]) -> dict[int, str]:
    """
    Map each slot of the GOT to the symbol that its relocation names
    """
    en = image.header.endian
    mapping = {}
    for section in image.sections:
        if section.name not in RELOCATION_SECTIONS or section.entsize == 0:
            continue
        body = section.file_bytes(image.data)
        for base in range(0, len(body) - RELA_ENTRY + 1, RELA_ENTRY):
            r_offset = read_int(en + "Q", body, base + RELA_OFFSET)
            r_info = read_int(en + "Q", body, base + RELA_INFO)
            sym_index = r_info >> 32
            if NO_SYMBOL < sym_index < len(names):
                mapping[r_offset] = names[sym_index]
    return mapping


def _stub_got_slot(entry: bytes, entry_addr: int, endian: str) -> int | None:
    """
    Work out the slot of the GOT that a stub jumps through
    """
    jmp = entry.find(JMP_RIP)
    if jmp == -1 or jmp + JMP_RIP_LEN > len(entry):
        return None
    disp = read_int(endian + "i", entry, jmp + len(JMP_RIP))
    return entry_addr + jmp + JMP_RIP_LEN + disp


def plt_map(image: ElfImage) -> dict[int, str]:
    """
    Map each PLT stub address to the imported symbol it jumps to
    """
    got_names = _got_to_name(image, _dynamic_names(image))
    en = image.header.endian
    result = {}
    for section in image.sections:
        if section.name not in STUB_SECTIONS:
            continue
        body = section.file_bytes(image.data)
        size = section.entsize or PLT_ENTRY
        for base in range(0, len(body) - size + 1, size):
            stub = section.addr + base
            got_slot = _stub_got_slot(body[base : base + size], stub, en)
            if got_slot in got_names:
                result[stub] = got_names[got_slot]
    return result


def resolve_call(image: ElfImage, target: int) -> str | None:
    """
    Return the import a call target resolves to, or None when it is local
    """
    return plt_map(image).get(target)
