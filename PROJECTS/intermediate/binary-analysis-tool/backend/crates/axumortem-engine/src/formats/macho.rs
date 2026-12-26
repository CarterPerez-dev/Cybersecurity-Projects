// ©AngelaMos | 2026
// macho.rs
//
// Mach-O binary format parser
//
// Parses Mach-O binaries via goblin::mach into a
// FormatResult. open_image returns the executable to
// analyze: the file itself, or the first slice of a
// universal (fat) binary that parses. Offsets inside a slice
// count from the start of the slice, so the image is parsed
// on its own bytes and its base is added to every offset
// that later passes use on the whole file. Extracts CPU type
// (x86/x86_64/ARM/ARM64), bitness, endianness, entry point,
// symbol presence (stripped detection), __DWARF segment
// (debug info), and MH_PIE flag. build_sections walks
// segments and their sections, mapping VM_PROT_* initprot
// flags to SectionPermissions with per-section SHA-256
// hashes; zero-fill sections, and the emptied ones in a dSYM
// file, have no bytes in the file. All sections of an object
// file share one segment that allows everything, so
// permissions_once_linked derives theirs from what is in
// them and from the segment the linker will put them in.
// build_macho_info scans load commands for CodeSignature,
// FunctionStarts, VersionMinMacosx, VersionMinIphoneos,
// BuildVersion, and dylib references. cpu_subtype_name
// decodes x86, ARM, and ARM64 subtypes. symbols() reads no
// more entries than the file has room for. Function hints
// are collected from non-stab N_SECT symbols for disassembly
// seeding.
//
// Connects to:
//   formats/mod.rs    - FormatResult, MachOInfo, SectionInfo,
//                        SegmentInfo, detect_common_anomalies,
//                        SectionHasher, stored_text
//   formats/dyld.rs   - symbols
//   passes/imports.rs - open_image
//   types.rs          - Architecture, BinaryFormat,
//                        Endianness, SectionPermissions

use goblin::mach::constants::{
    S_ATTR_PURE_INSTRUCTIONS, S_ATTR_SOME_INSTRUCTIONS, S_GB_ZEROFILL, S_THREAD_LOCAL_ZEROFILL,
    S_ZEROFILL, SECTION_TYPE, SEG_TEXT,
};
use goblin::mach::cputype::{CPU_TYPE_ARM, CPU_TYPE_ARM64, CPU_TYPE_X86, CPU_TYPE_X86_64};
use goblin::mach::load_command::{CommandVariant, SIZEOF_SECTION_32};
use goblin::mach::segment::Section;
use goblin::mach::symbols::{Nlist, SIZEOF_NLIST_32};
use goblin::mach::{Mach, MachO};

use super::{
    FormatResult, MachOInfo, SectionHasher, SectionInfo, SegmentInfo, detect_common_anomalies,
    stored_text,
};
use crate::error::EngineError;
use crate::types::{Architecture, BinaryFormat, Endianness, SectionPermissions};

const MH_OBJECT: u32 = 1;
const MH_EXECUTE: u32 = 2;
const MH_DYLIB: u32 = 6;
const MH_BUNDLE: u32 = 8;
const MH_DSYM: u32 = 10;
const MH_KEXT_BUNDLE: u32 = 11;

const VM_PROT_READ: u32 = 0x01;
const VM_PROT_WRITE: u32 = 0x02;
const VM_PROT_EXECUTE: u32 = 0x04;

pub(crate) struct Image<'a> {
    pub macho: MachO<'a>,
    pub bytes: &'a [u8],
    base: u64,
    is_universal: bool,
}

pub(crate) fn open_image<'a>(mach: Mach<'a>, data: &'a [u8]) -> Result<Image<'a>, EngineError> {
    let fat = match mach {
        Mach::Binary(macho) => {
            return Ok(Image {
                macho,
                bytes: data,
                base: 0,
                is_universal: false,
            });
        }
        Mach::Fat(fat) => fat,
    };

    let mut reason = "no architecture in universal binary".to_string();
    for arch in fat.iter_arches() {
        let arch = arch.map_err(|e| EngineError::InvalidBinary {
            reason: e.to_string(),
        })?;
        let bytes = arch.slice(data);
        match MachO::parse(bytes, 0) {
            Ok(macho) => {
                return Ok(Image {
                    macho,
                    bytes,
                    base: arch.offset.into(),
                    is_universal: true,
                });
            }
            Err(e) => reason = e.to_string(),
        }
    }
    Err(EngineError::InvalidBinary { reason })
}

pub(crate) fn symbols<'a>(
    macho: &MachO<'a>,
    image: &[u8],
) -> impl Iterator<Item = (&'a str, Nlist)> {
    macho
        .symbols()
        .take(image.len() / SIZEOF_NLIST_32)
        .flatten()
}

pub fn parse_macho(mach: Mach, data: &[u8]) -> Result<FormatResult, EngineError> {
    let image = open_image(mach, data)?;
    let macho = &image.macho;
    let architecture = map_architecture(macho.header.cputype);
    let bits = if macho.is_64 { 64 } else { 32 };
    let endianness = if macho.little_endian {
        Endianness::Little
    } else {
        Endianness::Big
    };
    let entry_point = macho.entry;

    let is_stripped = symbols(macho, image.bytes).next().is_none();

    let has_debug_info = macho
        .segments
        .iter()
        .any(|seg| seg.name().is_ok_and(|n| n == "__DWARF"));

    let is_pie = macho.header.flags & 0x0020_0000 != 0;

    let sections = build_sections(&image);
    let segments = build_segments(&image);
    let anomalies = detect_common_anomalies(&sections, entry_point, is_stripped);
    let macho_info = build_macho_info(macho, image.is_universal);

    let function_hints: Vec<u64> = symbols(macho, image.bytes)
        .filter(|(_, nlist)| {
            !nlist.is_stab()
                && nlist.n_type & 0x0e == 0x0e
                && nlist.n_value != 0
                && nlist.n_value != entry_point
        })
        .map(|(_, nlist)| nlist.n_value)
        .collect();

    Ok(FormatResult {
        format: BinaryFormat::MachO,
        architecture,
        bits,
        endianness,
        entry_point,
        is_stripped,
        is_pie,
        has_debug_info,
        sections,
        segments,
        anomalies,
        pe_info: None,
        elf_info: None,
        macho_info: Some(macho_info),
        function_hints,
    })
}

fn map_architecture(cputype: u32) -> Architecture {
    match cputype {
        CPU_TYPE_X86 => Architecture::X86,
        CPU_TYPE_X86_64 => Architecture::X86_64,
        CPU_TYPE_ARM => Architecture::Arm,
        CPU_TYPE_ARM64 => Architecture::Aarch64,
        other => Architecture::Other(format!("mach-cpu-{other:#x}")),
    }
}

fn file_type_name(filetype: u32) -> String {
    match filetype {
        MH_OBJECT => "Object".into(),
        MH_EXECUTE => "Execute".into(),
        MH_DYLIB => "Dylib".into(),
        MH_BUNDLE => "Bundle".into(),
        MH_DSYM => "Dsym".into(),
        MH_KEXT_BUNDLE => "Kext".into(),
        other => format!("Unknown({other})"),
    }
}

fn cpu_subtype_name(cputype: u32, cpusubtype: u32) -> String {
    let subtype = cpusubtype & 0x00FF_FFFF;
    match cputype {
        CPU_TYPE_X86 | CPU_TYPE_X86_64 => match subtype {
            3 => "ALL".into(),
            4 => "486".into(),
            8 => "PENTIUM_3".into(),
            9 => "PENTIUM_M".into(),
            10 => "PENTIUM_4".into(),
            11 => "ITANIUM".into(),
            12 => "XEON".into(),
            _ => format!("{subtype}"),
        },
        CPU_TYPE_ARM => match subtype {
            6 => "v6".into(),
            9 => "v7".into(),
            11 => "v7f".into(),
            12 => "v7s".into(),
            13 => "v7k".into(),
            _ => format!("{subtype}"),
        },
        CPU_TYPE_ARM64 => match subtype {
            0 => "ALL".into(),
            1 => "v8".into(),
            2 => "E".into(),
            _ => format!("{subtype}"),
        },
        _ => format!("{subtype}"),
    }
}

fn has_file_data(section: &Section) -> bool {
    let is_zero_fill = matches!(
        section.flags & SECTION_TYPE,
        S_ZEROFILL | S_GB_ZEROFILL | S_THREAD_LOCAL_ZEROFILL
    );
    section.offset != 0 && !is_zero_fill
}

fn permissions_once_linked(section: &Section) -> SectionPermissions {
    let is_code = section.flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS) != 0;
    let is_constant = section.segname().is_ok_and(|segment| segment == SEG_TEXT);
    SectionPermissions {
        read: true,
        write: !is_code && !is_constant,
        execute: is_code,
    }
}

fn build_sections(image: &Image) -> Vec<SectionInfo> {
    let mut hasher = SectionHasher::new(image.bytes);
    let mut sections = Vec::new();
    for segment in image.macho.segments.iter() {
        let initprot = segment.initprot;
        let seg_permissions = SectionPermissions {
            read: (initprot & VM_PROT_READ) != 0,
            write: (initprot & VM_PROT_WRITE) != 0,
            execute: (initprot & VM_PROT_EXECUTE) != 0,
        };
        let room = segment.cmdsize as usize / SIZEOF_SECTION_32;
        for (section, _) in segment.into_iter().take(room).map_while(Result::ok) {
            let permissions = if image.macho.header.filetype == MH_OBJECT {
                permissions_once_linked(&section)
            } else {
                seg_permissions.clone()
            };
            let offset = u64::from(section.offset);
            let (raw_offset, raw_size) = if has_file_data(&section) {
                (image.base + offset, section.size)
            } else {
                (0, 0)
            };
            let sha256 = hasher.hash(offset, raw_size);

            sections.push(SectionInfo {
                name: stored_text(section.name().unwrap_or("???")),
                virtual_address: section.addr,
                virtual_size: section.size,
                raw_offset,
                raw_size,
                permissions,
                sha256,
            });
        }
    }
    sections
}

fn build_segments(image: &Image) -> Vec<SegmentInfo> {
    image
        .macho
        .segments
        .iter()
        .map(|seg| {
            let name = seg.name().ok().map(|n| n.to_string());
            let initprot = seg.initprot;
            let permissions = SectionPermissions {
                read: (initprot & VM_PROT_READ) != 0,
                write: (initprot & VM_PROT_WRITE) != 0,
                execute: (initprot & VM_PROT_EXECUTE) != 0,
            };

            SegmentInfo {
                name,
                virtual_address: seg.vmaddr,
                virtual_size: seg.vmsize,
                file_offset: image.base.saturating_add(seg.fileoff),
                file_size: seg.filesize,
                permissions,
            }
        })
        .collect()
}

fn build_macho_info(macho: &MachO, is_universal: bool) -> MachOInfo {
    let file_type = file_type_name(macho.header.filetype);
    let cpu_subtype = cpu_subtype_name(macho.header.cputype, macho.header.cpusubtype);

    let mut has_code_signature = false;
    let mut has_function_starts = false;
    let mut min_os_version: Option<String> = None;
    let mut sdk_version: Option<String> = None;

    for lc in &macho.load_commands {
        match &lc.command {
            CommandVariant::CodeSignature(_) => {
                has_code_signature = true;
            }
            CommandVariant::FunctionStarts(_) => {
                has_function_starts = true;
            }
            CommandVariant::VersionMinMacosx(ver) => {
                min_os_version = Some(format!(
                    "{}.{}.{}",
                    ver.version >> 16,
                    (ver.version >> 8) & 0xFF,
                    ver.version & 0xFF,
                ));
                sdk_version = Some(format!(
                    "{}.{}.{}",
                    ver.sdk >> 16,
                    (ver.sdk >> 8) & 0xFF,
                    ver.sdk & 0xFF,
                ));
            }
            CommandVariant::VersionMinIphoneos(ver) if min_os_version.is_none() => {
                min_os_version = Some(format!(
                    "iOS {}.{}.{}",
                    ver.version >> 16,
                    (ver.version >> 8) & 0xFF,
                    ver.version & 0xFF,
                ));
                sdk_version = Some(format!(
                    "{}.{}.{}",
                    ver.sdk >> 16,
                    (ver.sdk >> 8) & 0xFF,
                    ver.sdk & 0xFF,
                ));
            }
            CommandVariant::BuildVersion(bv) if min_os_version.is_none() => {
                min_os_version = Some(format!(
                    "{}.{}.{}",
                    bv.minos >> 16,
                    (bv.minos >> 8) & 0xFF,
                    bv.minos & 0xFF,
                ));
                sdk_version = Some(format!(
                    "{}.{}.{}",
                    bv.sdk >> 16,
                    (bv.sdk >> 8) & 0xFF,
                    bv.sdk & 0xFF,
                ));
            }
            _ => {}
        }
    }

    let dylibs = macho
        .libs
        .iter()
        .filter(|lib| !lib.is_empty())
        .map(|lib| stored_text(lib))
        .collect();

    MachOInfo {
        file_type,
        cpu_subtype,
        is_universal,
        has_code_signature,
        min_os_version,
        sdk_version,
        dylibs,
        has_function_starts,
    }
}
