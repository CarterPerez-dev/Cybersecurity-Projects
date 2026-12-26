// ©AngelaMos | 2026
// mod.rs
//
// Binary format parsing dispatcher and shared format types
//
// detect_format recognizes ELF, PE, and Mach-O files by
// their magic bytes. with_object parses the file through
// goblin::Object::parse and hands the object to a reader;
// when that fails it tries once more without the tables the
// operating system does not load, because a program with a
// corrupt one still runs. parse_format dispatches the object
// to the ELF, PE, or Mach-O parser and returns a unified
// FormatResult. Defines all shared format types: SectionInfo
// and SegmentInfo with permissions and SHA-256 hashes,
// FormatAnomaly enum (entry point outside text, RWX
// sections, suspicious section names, empty names,
// virtual/raw size mismatches, overlay data, TLS callbacks,
// missing import tables, suspicious timestamps, malformed
// tables), format-specific info structs (PeInfo with DLL
// characteristics, ElfInfo with RELRO/BIND_NOW/stack
// executable flags, MachOInfo with code signature and dylib
// list). A section that is not mapped at run time contains no
// address, although its header says 0. analysis_regions
// falls back to the loaded segments when the sections do not
// describe the running program. SectionHasher and
// stored_text keep the size of a file in charge of how much
// is read and stored, whatever its headers claim.
// stored_text cuts names, and also error messages, because
// goblin can quote a whole table in one. It ends a text at
// the first NUL, which a JSONB column cannot contain.
// PACKER_SECTION_NAMES maps 19 section names to the packers
// that write them, and packer_of_section looks a name up for
// the anomalies here and for the entropy pass.
// detect_common_anomalies runs cross-format structural
// checks on entry point placement, RWX permissions, section
// naming, and size ratios. An entry point of 0 means that
// the file has none, which is normal for a library.
//
// Connects to:
//   address.rs        - JSON form of every address
//   formats/elf.rs    - parse_elf
//   formats/pe.rs     - parse_pe
//   formats/macho.rs  - parse_macho, open_image
//   formats/dyld.rs   - Mach-O import and export readers
//   passes/entropy.rs - packer_of_section, entry_section
//   pass.rs           - stored_text for error messages
//   types.rs          - Architecture, BinaryFormat, Endianness,
//                        SectionPermissions
//   error.rs          - EngineError

pub(crate) mod dyld;
mod elf;
pub(crate) mod macho;
mod pe;

use std::borrow::Cow;
use std::ops::Range;

use goblin::Object;
use goblin::elf::header::{EI_CLASS, ELFCLASS64, ELFMAG};
use goblin::mach::fat::FAT_MAGIC;
use goblin::mach::header::{MH_CIGAM, MH_CIGAM_64, MH_MAGIC, MH_MAGIC_64};
use goblin::pe::data_directories::{DataDirectoryType, SIZEOF_DATA_DIRECTORY};
use goblin::pe::header::{PE_POINTER_OFFSET, SIZEOF_COFF_HEADER, SIZEOF_PE_MAGIC};
use goblin::pe::optional_header::{
    MAGIC_64, SIZEOF_STANDARD_FIELDS_32, SIZEOF_STANDARD_FIELDS_64, SIZEOF_WINDOWS_FIELDS_32,
    SIZEOF_WINDOWS_FIELDS_64,
};
use serde::{Deserialize, Serialize};

use crate::address;
use crate::error::EngineError;
use crate::types::{Architecture, BinaryFormat, Endianness, SectionPermissions};

const PACKER_SECTION_NAMES: &[(&str, &str)] = &[
    ("UPX0", "UPX"),
    ("UPX1", "UPX"),
    ("UPX2", "UPX"),
    (".MPRESS1", "MPRESS"),
    (".MPRESS2", "MPRESS"),
    (".aspack", "ASPack"),
    (".adata", "ASPack"),
    (".nsp0", "NSPack"),
    (".nsp1", "NSPack"),
    (".nsp2", "NSPack"),
    ("PEC2TO", "PECompact"),
    ("PEC2", "PECompact"),
    ("pec1", "PECompact"),
    (".themida", "Themida"),
    (".vmp0", "VMProtect"),
    (".vmp1", "VMProtect"),
    (".vmp2", "VMProtect"),
    (".enigma1", "Enigma"),
    (".enigma2", "Enigma"),
];

const VIRTUAL_RAW_RATIO_THRESHOLD: f64 = 10.0;

const DOS_SIGNATURE: &[u8] = b"MZ";
const PE_SIGNATURE: &[u8; SIZEOF_PE_MAGIC] = b"PE\0\0";
const FIRST_JAVA_CLASS_VERSION: u32 = 45;

const ELF64_SECTION_TABLE_FIELDS: [Range<usize>; 2] = [0x28..0x30, 0x3c..0x40];
const ELF32_SECTION_TABLE_FIELDS: [Range<usize>; 2] = [0x20..0x24, 0x30..0x34];

const LOAD_SEGMENT: &str = "LOAD";
const TEXT_SECTIONS: &[&str] = &[".text", "__text"];
const SECTION_HASH_BUDGET: u64 = 4;
const MAX_TEXT_LENGTH: usize = 1_024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FormatResult {
    pub format: BinaryFormat,
    pub architecture: Architecture,
    pub bits: u8,
    pub endianness: Endianness,
    #[serde(with = "address")]
    pub entry_point: u64,
    pub is_stripped: bool,
    pub is_pie: bool,
    pub has_debug_info: bool,
    pub sections: Vec<SectionInfo>,
    pub segments: Vec<SegmentInfo>,
    pub anomalies: Vec<FormatAnomaly>,
    pub pe_info: Option<PeInfo>,
    pub elf_info: Option<ElfInfo>,
    pub macho_info: Option<MachOInfo>,
    #[serde(default, with = "address::list")]
    pub function_hints: Vec<u64>,
}

impl FormatResult {
    pub fn analysis_regions(&self) -> Cow<'_, [SectionInfo]> {
        let entry_is_covered =
            self.entry_point == 0 || entry_section(&self.sections, self.entry_point).is_some();
        if entry_is_covered && !self.sections.is_empty() {
            return Cow::Borrowed(&self.sections);
        }

        let segments = self
            .segments
            .iter()
            .enumerate()
            .filter(|(_, segment)| self.is_loaded(segment))
            .map(|(index, segment)| SectionInfo {
                name: format!("{}[{index}]", segment.name.as_deref().unwrap_or_default()),
                virtual_address: segment.virtual_address,
                virtual_size: segment.virtual_size,
                raw_offset: segment.file_offset,
                raw_size: segment.file_size,
                permissions: segment.permissions.clone(),
                sha256: String::new(),
            });
        Cow::Owned(self.sections.iter().cloned().chain(segments).collect())
    }

    fn is_loaded(&self, segment: &SegmentInfo) -> bool {
        match self.format {
            BinaryFormat::Elf => segment.name.as_deref() == Some(LOAD_SEGMENT),
            BinaryFormat::Pe | BinaryFormat::MachO => segment.permissions.read,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SectionInfo {
    pub name: String,
    #[serde(with = "address")]
    pub virtual_address: u64,
    pub virtual_size: u64,
    pub raw_offset: u64,
    pub raw_size: u64,
    pub permissions: SectionPermissions,
    pub sha256: String,
}

impl SectionInfo {
    pub fn is_mapped(&self) -> bool {
        self.permissions.read || self.permissions.execute
    }

    pub fn contains_address(&self, address: u64) -> bool {
        self.is_mapped()
            && address
                .checked_sub(self.virtual_address)
                .is_some_and(|distance| distance < self.virtual_size)
    }

    pub fn contains_offset(&self, offset: u64) -> bool {
        offset
            .checked_sub(self.raw_offset)
            .is_some_and(|distance| distance < self.raw_size)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SegmentInfo {
    pub name: Option<String>,
    #[serde(with = "address")]
    pub virtual_address: u64,
    pub virtual_size: u64,
    pub file_offset: u64,
    pub file_size: u64,
    pub permissions: SectionPermissions,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum FormatAnomaly {
    EntryPointOutsideText {
        #[serde(with = "address")]
        ep: u64,
        section: String,
    },
    EntryPointInLastSection {
        #[serde(with = "address")]
        ep: u64,
        section: String,
    },
    EntryPointOutsideSections {
        #[serde(with = "address")]
        ep: u64,
    },
    RwxSection {
        name: String,
    },
    EmptySectionName {
        index: usize,
    },
    StrippedBinary,
    SuspiciousSectionName {
        name: String,
        reason: String,
    },
    ZeroSizeCodeSection {
        name: String,
    },
    VirtualRawSizeMismatch {
        name: String,
        virtual_size: u64,
        raw_size: u64,
        ratio: f64,
    },
    OverlayData {
        offset: u64,
        size: u64,
    },
    TlsCallbacksPresent {
        count: usize,
    },
    NoImportTable,
    SuspiciousTimestamp {
        value: u32,
        reason: String,
    },
    MalformedTable {
        table: String,
        reason: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeInfo {
    #[serde(with = "address")]
    pub image_base: u64,
    pub subsystem: String,
    pub dll_characteristics: PeDllCharacteristics,
    pub timestamp: u32,
    pub linker_version: String,
    pub tls_callback_count: usize,
    pub has_overlay: bool,
    pub overlay_size: u64,
    pub rich_header_present: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeDllCharacteristics {
    pub aslr: bool,
    pub dep: bool,
    pub cfg: bool,
    pub no_seh: bool,
    pub force_integrity: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElfInfo {
    pub os_abi: String,
    pub elf_type: String,
    pub interpreter: Option<String>,
    pub gnu_relro: bool,
    pub bind_now: bool,
    pub stack_executable: bool,
    pub needed_libraries: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachOInfo {
    pub file_type: String,
    pub cpu_subtype: String,
    pub is_universal: bool,
    pub has_code_signature: bool,
    pub min_os_version: Option<String>,
    pub sdk_version: Option<String>,
    pub dylibs: Vec<String>,
    pub has_function_starts: bool,
}

pub fn detect_format(data: &[u8]) -> Option<BinaryFormat> {
    if data.starts_with(ELFMAG) {
        return Some(BinaryFormat::Elf);
    }
    if pe_header_offset(data).is_some() {
        return Some(BinaryFormat::Pe);
    }
    match u32::from_be_bytes(*data.first_chunk()?) {
        MH_MAGIC | MH_CIGAM | MH_MAGIC_64 | MH_CIGAM_64 => Some(BinaryFormat::MachO),
        FAT_MAGIC => {
            let slices = u32::from_be_bytes(*data[size_of::<u32>()..].first_chunk()?);
            (slices < FIRST_JAVA_CLASS_VERSION).then_some(BinaryFormat::MachO)
        }
        _ => None,
    }
}

pub fn parse_format(data: &[u8]) -> Result<FormatResult, EngineError> {
    with_object(data, |object, image, malformed_table| {
        let mut result = match object {
            Object::Elf(elf) => elf::parse_elf(&elf, image),
            Object::PE(pe) => pe::parse_pe(&pe, image),
            Object::Mach(mach) => macho::parse_macho(mach, image),
            _ => Err(EngineError::UnsupportedFormat {
                format: "unknown".into(),
            }),
        }?;
        result.anomalies.extend(malformed_table);
        Ok(result)
    })
}

pub(crate) fn with_object<T>(
    data: &[u8],
    read: impl FnOnce(Object, &[u8], Option<FormatAnomaly>) -> Result<T, EngineError>,
) -> Result<T, EngineError> {
    let reason = match Object::parse(data) {
        Ok(object) => return read(object, data, None),
        Err(error) => error.to_string(),
    };
    if let Some((image, table)) = without_unloaded_tables(data)
        && let Ok(object) = Object::parse(&image)
    {
        let anomaly = FormatAnomaly::MalformedTable {
            table: table.into(),
            reason,
        };
        return read(object, &image, Some(anomaly));
    }
    Err(EngineError::InvalidBinary { reason })
}

fn without_unloaded_tables(data: &[u8]) -> Option<(Vec<u8>, &'static str)> {
    let (fields, table) = match detect_format(data)? {
        BinaryFormat::Elf if data.get(EI_CLASS) == Some(&ELFCLASS64) => {
            (ELF64_SECTION_TABLE_FIELDS, "section headers")
        }
        BinaryFormat::Elf => (ELF32_SECTION_TABLE_FIELDS, "section headers"),
        BinaryFormat::Pe => (
            unloaded_pe_directories(data)?,
            "certificate or debug directory",
        ),
        BinaryFormat::MachO => return None,
    };
    let mut image = data.to_vec();
    for field in fields {
        image.get_mut(field)?.fill(0);
    }
    Some((image, table))
}

fn pe_header_offset(data: &[u8]) -> Option<usize> {
    let pointer = data
        .strip_prefix(DOS_SIGNATURE)?
        .get(PE_POINTER_OFFSET as usize - DOS_SIGNATURE.len()..)?
        .first_chunk()?;
    let offset = u32::from_le_bytes(*pointer) as usize;
    data.get(offset..)?
        .starts_with(PE_SIGNATURE)
        .then_some(offset)
}

fn unloaded_pe_directories(data: &[u8]) -> Option<[Range<usize>; 2]> {
    let optional_header = pe_header_offset(data)? + SIZEOF_PE_MAGIC + SIZEOF_COFF_HEADER;
    let magic = u16::from_le_bytes(*data.get(optional_header..)?.first_chunk()?);
    let fields = if magic == MAGIC_64 {
        SIZEOF_STANDARD_FIELDS_64 + SIZEOF_WINDOWS_FIELDS_64
    } else {
        SIZEOF_STANDARD_FIELDS_32 + SIZEOF_WINDOWS_FIELDS_32
    };
    Some(
        [
            DataDirectoryType::CertificateTable,
            DataDirectoryType::DebugTable,
        ]
        .map(|directory| {
            let start = optional_header + fields + directory as usize * SIZEOF_DATA_DIRECTORY;
            start..start + SIZEOF_DATA_DIRECTORY
        }),
    )
}

struct SectionHasher<'a> {
    data: &'a [u8],
    budget: u64,
}

impl<'a> SectionHasher<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            budget: data.len() as u64 * SECTION_HASH_BUDGET,
        }
    }

    fn hash(&mut self, offset: u64, size: u64) -> String {
        let bytes = file_range(self.data, offset, size);
        match self.budget.checked_sub(bytes.len() as u64) {
            Some(rest) if !bytes.is_empty() => {
                self.budget = rest;
                crate::sha256_hex(bytes)
            }
            _ => String::new(),
        }
    }
}

pub(crate) fn file_range(data: &[u8], offset: u64, size: u64) -> &[u8] {
    offset
        .checked_add(size)
        .and_then(|end| data.get(offset as usize..end as usize))
        .unwrap_or_default()
}

pub(crate) fn stored_text(text: &str) -> String {
    let text = text.split('\0').next().unwrap_or_default();
    text[..text.floor_char_boundary(MAX_TEXT_LENGTH)].to_string()
}

pub(crate) fn entry_section(sections: &[SectionInfo], entry_point: u64) -> Option<&SectionInfo> {
    sections
        .iter()
        .find(|s| entry_point != 0 && s.contains_address(entry_point))
}

pub(crate) fn packer_of_section(name: &str) -> Option<&'static str> {
    PACKER_SECTION_NAMES
        .iter()
        .find(|&&(section_name, _)| section_name == name)
        .map(|&(_, packer)| packer)
}

fn detect_entry_point_anomalies(sections: &[SectionInfo], ep: u64) -> Vec<FormatAnomaly> {
    if ep == 0 || sections.is_empty() {
        return Vec::new();
    }
    let Some(section) = entry_section(sections, ep) else {
        return vec![FormatAnomaly::EntryPointOutsideSections { ep }];
    };
    if TEXT_SECTIONS.contains(&section.name.as_str()) {
        return Vec::new();
    }

    let mut anomalies = vec![FormatAnomaly::EntryPointOutsideText {
        ep,
        section: section.name.clone(),
    }];
    let mapped: Vec<&SectionInfo> = sections.iter().filter(|s| s.is_mapped()).collect();
    if let [_, .., last] = mapped.as_slice()
        && last.contains_address(ep)
    {
        anomalies.push(FormatAnomaly::EntryPointInLastSection {
            ep,
            section: last.name.clone(),
        });
    }
    anomalies
}

fn detect_common_anomalies(
    sections: &[SectionInfo],
    entry_point: u64,
    is_stripped: bool,
) -> Vec<FormatAnomaly> {
    let mut anomalies = detect_entry_point_anomalies(sections, entry_point);

    for (idx, section) in sections.iter().enumerate() {
        if section.permissions.is_rwx() {
            anomalies.push(FormatAnomaly::RwxSection {
                name: section.name.clone(),
            });
        }

        if section.name.is_empty() {
            anomalies.push(FormatAnomaly::EmptySectionName { index: idx });
        }

        if let Some(packer) = packer_of_section(&section.name) {
            anomalies.push(FormatAnomaly::SuspiciousSectionName {
                name: section.name.clone(),
                reason: format!("{packer} packer"),
            });
        }

        if section.permissions.execute && section.virtual_size == 0 {
            anomalies.push(FormatAnomaly::ZeroSizeCodeSection {
                name: section.name.clone(),
            });
        }

        if section.raw_size > 0 {
            let ratio = section.virtual_size as f64 / section.raw_size as f64;
            if ratio > VIRTUAL_RAW_RATIO_THRESHOLD {
                anomalies.push(FormatAnomaly::VirtualRawSizeMismatch {
                    name: section.name.clone(),
                    virtual_size: section.virtual_size,
                    raw_size: section.raw_size,
                    ratio,
                });
            }
        }
    }

    if is_stripped {
        anomalies.push(FormatAnomaly::StrippedBinary);
    }

    anomalies
}
