"""
©AngelaMos | 2026
test_elf.py

Tests for the ELF parser

The expected numbers are the ones that readelf shows for the fixture gate. The
last test reads the same file with pyelftools as well, a library that the engine
itself does not use, but only compares four numbers: the entry point, the number
of sections, and the addresses of .text and check().

Tests:
  Header (without e_phoff), .text, .rodata, check, main - the values for gate
  .bss - has no bytes in the file
  Something that is no ELF file - is refused

Connects to:
  elf.py - the code under test
"""

from io import BytesIO

import pytest
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

from rveng.engine import elf


@pytest.fixture(scope = "module")
def image(gate_bytes: bytes) -> elf.ElfImage:
    return elf.ElfImage(gate_bytes)


def test_header_matches_readelf(image: elf.ElfImage):
    hdr = image.header
    assert hdr.e_type == 2
    assert hdr.e_machine == 0x3E
    assert hdr.e_entry == 0x401060
    assert hdr.e_shoff == 13984
    assert hdr.e_shentsize == 64
    assert hdr.e_shnum == 30
    assert hdr.e_shstrndx == 29


def test_rejects_non_elf():
    with pytest.raises(elf.NotAnElfError):
        elf.ElfImage(b"not an elf at all, definitely not")


def test_text_section(image: elf.ElfImage):
    text = image.section(".text")
    assert text is not None
    assert text.addr == 0x401060
    assert text.offset == 0x1060
    assert text.size == 0x182
    assert text.flag_str == "AX"


def test_rodata_holds_the_secret(image: elf.ElfImage):
    rodata = image.section(".rodata")
    assert rodata is not None
    assert rodata.addr == 0x402000
    assert b"the_flag_is_here" in rodata.file_bytes(image.data)


def test_bss_is_nobits_no_file_bytes(image: elf.ElfImage):
    bss = image.section(".bss")
    assert bss is not None
    assert bss.is_nobits
    assert bss.file_bytes(image.data) == b""


def test_check_symbol(image: elf.ElfImage):
    check = image.symbol("check")
    assert check is not None
    assert check.value == 0x401146
    assert check.size == 30
    assert check.type_name == "FUNC"
    assert check.bind_name == "GLOBAL"


def test_main_symbol(image: elf.ElfImage):
    main = image.symbol("main")
    assert main is not None
    assert main.value == 0x401164
    assert main.size == 126


def test_matches_pyelftools(gate_bytes: bytes, image: elf.ElfImage):
    ref = ELFFile(BytesIO(gate_bytes))
    assert image.header.e_entry == ref.header.e_entry
    assert image.header.e_shnum == ref.num_sections()
    text, ref_text = image.section(".text"), ref.get_section_by_name(".text")
    assert text is not None
    assert ref_text is not None
    assert text.addr == ref_text.header.sh_addr
    check, ref_symbols = image.symbol("check"), ref.get_section_by_name(".symtab")
    assert check is not None
    assert isinstance(ref_symbols, SymbolTableSection)
    ref_check = ref_symbols.get_symbol_by_name("check")
    assert ref_check is not None
    assert check.value == ref_check[0].entry.st_value
