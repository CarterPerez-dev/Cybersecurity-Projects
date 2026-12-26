// ©AngelaMos | 2026
// dyld.rs
//
// Mach-O import and export readers
//
// Reads the tables dyld uses to bind an image, so the lists
// match what happens at run time whatever the symbol table
// says. imports() reads the bind opcodes of LC_DYLD_INFO and
// the import table of LC_DYLD_CHAINED_FIXUPS; a file with
// neither, such as an object file, is described by the
// undefined symbols of its symbol table. The library stays
// blank for a symbol that any loaded image may provide, and
// a C++ definition that chained fixups bind weakly to the
// image itself is not an import. exports() walks the export
// trie. goblin offers both lists, but it repeats an import
// as often as a bind opcode asks, indexes segments and
// libraries unchecked, and recurses through the trie, so a
// file of 200 bytes can exhaust the heap or the stack. Here
// a symbol is listed once however often it is bound, an
// index that leads nowhere leaves a blank, and each trie
// node is visited once from an explicit stack. A truncated
// table ends the list where it breaks.
//
// Connects to:
//   formats/mod.rs    - file_range, MAX_TEXT_LENGTH
//   formats/macho.rs  - symbols
//   passes/imports.rs - turns both lists into entries

use std::collections::HashSet;

use goblin::mach::MachO;
use goblin::mach::bind_opcodes::{
    BIND_IMMEDIATE_MASK, BIND_OPCODE_ADD_ADDR_ULEB, BIND_OPCODE_DO_BIND,
    BIND_OPCODE_DO_BIND_ADD_ADDR_IMM_SCALED, BIND_OPCODE_DO_BIND_ADD_ADDR_ULEB,
    BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB, BIND_OPCODE_DONE, BIND_OPCODE_MASK,
    BIND_OPCODE_SET_ADDEND_SLEB, BIND_OPCODE_SET_DYLIB_ORDINAL_IMM,
    BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB, BIND_OPCODE_SET_DYLIB_SPECIAL_IMM,
    BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB, BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM,
};
use goblin::mach::exports::EXPORT_SYMBOL_FLAGS_REEXPORT;
use goblin::mach::header::MH_TWOLEVEL;
use goblin::mach::load_command::CommandVariant;
use goblin::mach::symbols::N_SECT;

use super::{MAX_TEXT_LENGTH, file_range, macho};

const BIND_OPCODE_THREADED: u8 = 0xd0;
const BIND_SUBOPCODE_THREADED_SET_TABLE_SIZE: u8 = 0;

const CHAINED_IMPORT: u32 = 1;
const CHAINED_IMPORT_ADDEND: u32 = 2;
const CHAINED_IMPORT_ADDEND64: u32 = 3;
const CHAINED_SYMBOLS_UNCOMPRESSED: u32 = 0;

const SELF_LIBRARY: i64 = 0;
const FLAT_LOOKUP: i64 = -2;
const WEAK_LOOKUP: i64 = -3;
const FIRST_SPECIAL_ORDINAL_8: u8 = 0xf1;
const FIRST_SPECIAL_ORDINAL_16: u16 = 0xfff1;
const SYMBOL_ORDINAL_SHIFT: u16 = 8;

pub(crate) struct Import {
    pub name: String,
    pub library: String,
    pub address: Option<u64>,
}

pub(crate) struct Export {
    pub name: String,
    pub address: u64,
    pub forward_target: Option<String>,
}

pub(crate) fn imports(macho: &MachO, image: &[u8]) -> Vec<Import> {
    let mut list = ImportList {
        libraries: &macho.libs,
        defined: macho::symbols(macho, image)
            .filter(|(_, symbol)| symbol.is_global() && symbol.get_type() == N_SECT)
            .map(|(name, _)| name.as_bytes())
            .collect(),
        seen: HashSet::new(),
        imports: Vec::new(),
    };
    let commands = macho.load_commands.iter().rev();

    let binds = commands.clone().find_map(|c| match c.command {
        CommandVariant::DyldInfo(info) | CommandVariant::DyldInfoOnly(info) => Some(info),
        _ => None,
    });
    if let Some(info) = binds {
        let eager = file_range(image, info.bind_off.into(), info.bind_size.into());
        let lazy = file_range(image, info.lazy_bind_off.into(), info.lazy_bind_size.into());
        read_binds(eager, false, macho, &mut list);
        read_binds(lazy, true, macho, &mut list);
    }

    let fixups = commands.clone().find_map(|c| match c.command {
        CommandVariant::DyldChainedFixups(table) => Some(table),
        _ => None,
    });
    if let Some(table) = fixups {
        let table = file_range(image, table.dataoff.into(), table.datasize.into());
        read_chained_imports(table, &mut list);
    }

    if binds.is_none() && fixups.is_none() {
        read_undefined_symbols(macho, image, &mut list);
    }
    list.imports
}

struct ImportList<'a> {
    libraries: &'a [&'a str],
    defined: HashSet<&'a [u8]>,
    seen: HashSet<&'a [u8]>,
    imports: Vec<Import>,
}

impl<'a> ImportList<'a> {
    fn add(&mut self, name: &'a [u8], ordinal: i64, address: Option<u64>) {
        let is_own_definition = ordinal == WEAK_LOOKUP && self.defined.contains(name);
        if name.is_empty() || is_own_definition || !self.seen.insert(name) {
            return;
        }
        self.imports.push(Import {
            name: text(name),
            library: library_name(self.libraries, ordinal),
            address,
        });
    }
}

fn read_binds<'a>(
    stream: &'a [u8],
    is_lazy: bool,
    macho: &MachO,
    list: &mut ImportList<'a>,
) -> Option<()> {
    let pointer_size = if macho.is_64 { 8 } else { 4 };
    let mut reader = Reader::at(stream, 0);
    let mut name: &[u8] = &[];
    let mut ordinal = SELF_LIBRARY;
    let mut address: Option<u64> = None;

    loop {
        let byte = reader.byte()?;
        let immediate = byte & BIND_IMMEDIATE_MASK;
        let mut bound_size = None;
        match byte & BIND_OPCODE_MASK {
            BIND_OPCODE_DONE if is_lazy => {
                (name, ordinal, address) = (&[], SELF_LIBRARY, None);
            }
            BIND_OPCODE_DONE => return Some(()),
            BIND_OPCODE_SET_DYLIB_ORDINAL_IMM => ordinal = immediate.into(),
            BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB => ordinal = reader.uleb()? as i64,
            BIND_OPCODE_SET_DYLIB_SPECIAL_IMM => {
                ordinal = if immediate == 0 {
                    SELF_LIBRARY
                } else {
                    (immediate | BIND_OPCODE_MASK).cast_signed().into()
                };
            }
            BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM => name = reader.name()?,
            BIND_OPCODE_SET_ADDEND_SLEB => {
                reader.uleb()?;
            }
            BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB => {
                let offset = reader.uleb()?;
                address = macho
                    .segments
                    .get(usize::from(immediate))
                    .map(|segment| segment.vmaddr.wrapping_add(offset));
            }
            BIND_OPCODE_ADD_ADDR_ULEB => {
                let distance = reader.uleb()?;
                address = address.map(|a| a.wrapping_add(distance));
            }
            BIND_OPCODE_DO_BIND => bound_size = Some(pointer_size),
            BIND_OPCODE_DO_BIND_ADD_ADDR_ULEB => {
                bound_size = Some(reader.uleb()?.wrapping_add(pointer_size));
            }
            BIND_OPCODE_DO_BIND_ADD_ADDR_IMM_SCALED => {
                bound_size = Some(pointer_size * (u64::from(immediate) + 1));
            }
            BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB => {
                let count = reader.uleb()?;
                let stride = reader.uleb()?.wrapping_add(pointer_size);
                bound_size = (count > 0).then(|| count.wrapping_mul(stride));
            }
            BIND_OPCODE_THREADED if immediate == BIND_SUBOPCODE_THREADED_SET_TABLE_SIZE => {
                reader.uleb()?;
            }
            _ => {}
        }
        if let Some(size) = bound_size {
            list.add(name, ordinal, address);
            address = address.map(|a| a.wrapping_add(size));
        }
    }
}

fn read_chained_imports<'a>(table: &'a [u8], list: &mut ImportList<'a>) -> Option<()> {
    let field = |offset: usize| -> Option<u32> {
        Some(u32::from_le_bytes(*table.get(offset..)?.first_chunk()?))
    };
    let imports = table.get(field(8)? as usize..)?;
    let names = table.get(field(12)? as usize..)?;
    let count = field(16)? as usize;
    let format = field(20)?;
    if field(24)? != CHAINED_SYMBOLS_UNCOMPRESSED {
        return None;
    }
    let entry_size = match format {
        CHAINED_IMPORT => 4,
        CHAINED_IMPORT_ADDEND => 8,
        CHAINED_IMPORT_ADDEND64 => 16,
        _ => return None,
    };

    for entry in imports.chunks_exact(entry_size).take(count) {
        let (ordinal, name_offset) = if format == CHAINED_IMPORT_ADDEND64 {
            let entry = u64::from_le_bytes(*entry.first_chunk()?);
            let ordinal = entry as u16;
            let ordinal = if ordinal < FIRST_SPECIAL_ORDINAL_16 {
                ordinal.into()
            } else {
                ordinal.cast_signed().into()
            };
            (ordinal, entry >> 32)
        } else {
            let entry = u32::from_le_bytes(*entry.first_chunk()?);
            (short_ordinal(entry as u8), u64::from(entry >> 9))
        };
        list.add(name_at(names, name_offset as usize), ordinal, None);
    }
    Some(())
}

fn read_undefined_symbols<'a>(macho: &MachO<'a>, image: &[u8], list: &mut ImportList<'a>) {
    let is_two_level = macho.header.flags & MH_TWOLEVEL != 0;
    for (name, symbol) in macho::symbols(macho, image) {
        let is_common = symbol.n_value != 0;
        if symbol.is_global() && symbol.is_undefined() && !symbol.is_stab() && !is_common {
            let ordinal = if is_two_level {
                short_ordinal((symbol.n_desc >> SYMBOL_ORDINAL_SHIFT) as u8)
            } else {
                FLAT_LOOKUP
            };
            list.add(name.as_bytes(), ordinal, None);
        }
    }
}

fn short_ordinal(ordinal: u8) -> i64 {
    if ordinal < FIRST_SPECIAL_ORDINAL_8 {
        ordinal.into()
    } else {
        ordinal.cast_signed().into()
    }
}

fn library_name(libraries: &[&str], ordinal: i64) -> String {
    usize::try_from(ordinal)
        .ok()
        .and_then(|index| libraries.get(index))
        .map_or_else(String::new, |library| text(library.as_bytes()))
}

pub(crate) fn exports(macho: &MachO, image: &[u8]) -> Vec<Export> {
    let trie = macho
        .load_commands
        .iter()
        .rev()
        .find_map(|c| match c.command {
            CommandVariant::DyldInfo(info) | CommandVariant::DyldInfoOnly(info) => {
                Some((info.export_off, info.export_size))
            }
            CommandVariant::DyldExportsTrie(table) => Some((table.dataoff, table.datasize)),
            _ => None,
        })
        .map(|(offset, size)| file_range(image, offset.into(), size.into()))
        .unwrap_or_default();

    let mut exports = Vec::new();
    let mut name = Vec::new();
    let mut queued = HashSet::from([0]);
    let mut pending: Vec<(usize, usize, &[u8])> = vec![(0, 0, &[])];
    while let Some((offset, prefix_length, label)) = pending.pop() {
        name.truncate(prefix_length);
        name.extend(label.iter().take(MAX_TEXT_LENGTH - prefix_length));

        let mut node = Reader::at(trie, offset);
        let Some(terminal_size) = node.uleb() else {
            continue;
        };
        if terminal_size > 0
            && let Some(export) = read_export(&name, node, &macho.libs)
        {
            exports.push(export);
        }

        node.position = node.position.saturating_add(terminal_size as usize);
        let first_child = pending.len();
        for _ in 0..node.byte().unwrap_or(0) {
            let (Some(label), Some(child)) = (node.name(), node.uleb()) else {
                break;
            };
            if queued.insert(child as usize) {
                pending.push((child as usize, name.len(), label));
            }
        }
        pending[first_child..].reverse();
    }
    exports
}

fn read_export(name: &[u8], mut terminal: Reader, libraries: &[&str]) -> Option<Export> {
    let name = text(name);
    let flags = terminal.uleb()?;
    let value = terminal.uleb()?;
    if flags & EXPORT_SYMBOL_FLAGS_REEXPORT == 0 {
        return Some(Export {
            name,
            address: value,
            forward_target: None,
        });
    }
    let library = library_name(libraries, value as i64);
    let target = match terminal.name()? {
        [] => name.clone(),
        renamed => text(renamed),
    };
    Some(Export {
        name,
        address: 0,
        forward_target: Some(format!("{library}!{target}")),
    })
}

#[derive(Clone, Copy)]
struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn at(bytes: &'a [u8], position: usize) -> Self {
        Self { bytes, position }
    }

    fn byte(&mut self) -> Option<u8> {
        let byte = *self.bytes.get(self.position)?;
        self.position += 1;
        Some(byte)
    }

    fn uleb(&mut self) -> Option<u64> {
        let mut value = 0;
        for shift in (0..u64::BITS).step_by(7) {
            let byte = self.byte()?;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Some(value);
            }
        }
        None
    }

    fn name(&mut self) -> Option<&'a [u8]> {
        let rest = self.bytes.get(self.position..)?;
        let length = rest.iter().position(|&byte| byte == 0)?;
        self.position += length + 1;
        Some(&rest[..length])
    }
}

fn name_at(bytes: &[u8], offset: usize) -> &[u8] {
    let rest = bytes.get(offset..).unwrap_or_default();
    let window = &rest[..rest.len().min(MAX_TEXT_LENGTH)];
    window.split(|&byte| byte == 0).next().unwrap_or_default()
}

fn text(name: &[u8]) -> String {
    String::from_utf8_lossy(&name[..name.len().min(MAX_TEXT_LENGTH)]).into_owned()
}
