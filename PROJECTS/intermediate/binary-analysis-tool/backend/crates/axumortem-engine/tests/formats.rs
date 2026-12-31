// ©AngelaMos | 2026
// formats.rs
//
// Engine tests against small real ELF, PE, and Mach-O files
//
// All fixtures but hello_elf and its stripped copy are made
// by build.sh in tests/fixtures/src. The Mach-O tests wrap a
// thin file in a universal header and expect the same result,
// and expect the same imports from bind opcodes, chained
// fixups, and the symbol table of an object file. The ELF
// tests pack, strip, and damage the section table of
// hello_elf, none of which stops Linux from running it, and
// compare the hardening flags with what the linker was told.
// The PE tests cover exported and forwarded functions, a
// damaged debug directory, sections with the name of a
// packer, TLS callbacks, and a TLS directory that makes the
// parser panic. The tests over COMPILED_FILES expect no
// entry point, packing, or section findings for any of them.
// Another moves the entry point of one and expects the
// finding. Addresses are compared in the JSON of the
// results, where a number above 2^53 would lose its last
// digits in every client that reads numbers as doubles.
//
// Connects to:
//   common/mod.rs   - fixture loading, engine run
//   formats/mod.rs  - FormatResult, SectionInfo
//   passes/         - results of all six passes

mod common;

use std::collections::BTreeSet;

use axumortem_engine::formats::FormatResult;
use axumortem_engine::types::EntropyClassification;
use common::{
    ELF_ENTRY, ELF_PHNUM, ELF_PHOFF, ELF_SHNUM, ELF_SHOFF, ELF_SHSTRNDX, analyze, failed_passes,
    import_names, load_fixture, pe_header, scored_rules,
};
use serde_json::{Value, from_value, json, to_value};

const FAT_MAGIC: u32 = 0xcafe_babe;
const CPU_TYPE_X86_64: u32 = 0x0100_0007;
const CPU_TYPE_ARM64: u32 = 0x0100_000c;
const SLICE_ALIGNMENT: usize = 0x4000;

const ELF_TYPE: usize = 0x10;
const ET_REL: u8 = 1;
const PT_NULL: u32 = 0;
const PT_INTERP: u32 = 3;
const PT_GNU_STACK: u32 = 0x6474_e551;
const PROGRAM_HEADER_SIZE: usize = 56;
const P_FILESZ: usize = 32;

const PE_OPTIONAL_HEADER: usize = 24;
const PE_IMAGE_BASE: usize = PE_OPTIONAL_HEADER + 24;
const MACHO_SEGMENT_ADDRESS: usize = 16;
const MACHO_SECTION_SEGMENT: usize = 16;
const MACHO_SECTION_OFFSET: usize = 48;

const COMPILED_FILES: [&str; 13] = [
    "hello_elf",
    "hello_elf_stripped",
    "elf_static_pie",
    "elf_high_addresses",
    "elf_i386_no_stack_header",
    "elf_arm_no_stack_header",
    "libexports.so",
    "exports.dll",
    "tls_no_callbacks.dll",
    "macho_dyld_info",
    "macho_chained_fixups",
    "macho_object",
    "libexports.dylib",
];

const ENTRY_POINT: &str = "Entry Point Anomalies";
const PACKING: &str = "Packing Indicators";
const SECTIONS: &str = "Section Anomalies";
const NOTHING: [String; 0] = [];

fn universal(slices: &[(u32, &[u8])]) -> Vec<u8> {
    let mut header = [FAT_MAGIC, slices.len() as u32].to_vec();
    let mut body = Vec::new();
    for (cpu_type, slice) in slices {
        body.resize(body.len().next_multiple_of(SLICE_ALIGNMENT), 0);
        let offset = (SLICE_ALIGNMENT + body.len()) as u32;
        header.extend([*cpu_type, 3, offset, slice.len() as u32, 14]);
        body.extend_from_slice(slice);
    }
    let mut file: Vec<u8> = header
        .iter()
        .flat_map(|field| field.to_be_bytes())
        .collect();
    file.resize(SLICE_ALIGNMENT, 0);
    file.extend(body);
    file
}

fn without_section_table(mut elf: Vec<u8>) -> Vec<u8> {
    elf[ELF_SHOFF..ELF_SHOFF + 8].fill(0);
    elf[ELF_SHNUM..ELF_SHSTRNDX + 2].fill(0);
    elf
}

fn with_entry_point(mut elf: Vec<u8>, address: u64) -> Vec<u8> {
    elf[ELF_ENTRY..ELF_ENTRY + 8].copy_from_slice(&address.to_le_bytes());
    elf
}

fn program_header(elf: &[u8], kind: u32) -> usize {
    let table = elf[ELF_PHOFF] as usize;
    (0..elf[ELF_PHNUM] as usize)
        .map(|index| table + index * PROGRAM_HEADER_SIZE)
        .find(|&header| elf[header..].starts_with(&kind.to_le_bytes()))
        .unwrap()
}

fn position(file: &[u8], bytes: &[u8]) -> usize {
    file.windows(bytes.len()).position(|w| w == bytes).unwrap()
}

fn results(file: &[u8]) -> Value {
    let ctx = analyze(file).0;
    json!({
        "format": ctx.format_result,
        "imports": ctx.import_result,
        "strings": ctx.string_result,
        "entropy": ctx.entropy_result,
        "disassembly": ctx.disassembly_result,
        "threat": ctx.threat_result,
    })
}

fn largest_integer(value: &Value) -> u64 {
    match value {
        Value::Number(number) => number.as_u64().unwrap_or_default(),
        Value::Array(items) => items.iter().map(largest_integer).max().unwrap_or_default(),
        Value::Object(fields) => fields
            .values()
            .map(largest_integer)
            .max()
            .unwrap_or_default(),
        _ => 0,
    }
}

#[test]
fn no_client_can_round_an_address() {
    const EXACT_IN_A_DOUBLE: u64 = 1 << 53;
    const HIGH_ADDRESS: u64 = 0xffff_f800_0000_0000;
    const LAST_SECTION: u64 = 0xffff_ffff_8100_2328;
    const FIRST_FUNCTION: [u8; 4] = [0x8d, 0x04, 0x37, 0xc3];
    const JUMP_BETWEEN_TWO_RETURNS: [u8; 4] = [0x75, 0x01, 0xc3, 0xc3];
    let elf = load_fixture("elf_high_addresses");
    let mut branching = elf.clone();
    let code = position(&elf, &FIRST_FUNCTION);
    branching[code..code + 4].copy_from_slice(&JUMP_BETWEEN_TWO_RETURNS);
    let mut pe = load_fixture("exports.dll");
    let image_base = pe_header(&pe) + PE_IMAGE_BASE;
    pe[image_base..image_base + 8].copy_from_slice(&HIGH_ADDRESS.to_le_bytes());
    let mut macho = load_fixture("macho_dyld_info");
    let data_segment = position(&macho, b"__DATA\0\0") + MACHO_SEGMENT_ADDRESS;
    macho[data_segment..data_segment + 8].copy_from_slice(&HIGH_ADDRESS.to_le_bytes());

    for (file, field, address) in [
        (elf.clone(), "/format/entry_point", "0xffffffff8100129c"),
        (
            with_entry_point(elf.clone(), HIGH_ADDRESS),
            "/format/anomalies/0/EntryPointOutsideSections/ep",
            "0xfffff80000000000",
        ),
        (
            with_entry_point(elf, LAST_SECTION),
            "/format/anomalies/1/EntryPointInLastSection/ep",
            "0xffffffff81002328",
        ),
        (
            branching,
            "/disassembly/functions/0/cfg/edges/0/to",
            "0xffffffff8100129f",
        ),
        (pe, "/format/pe_info/image_base", "0xfffff80000000000"),
        (macho, "/imports/imports/1/address", "0xfffff80000000008"),
    ] {
        let results = results(&file);
        assert_eq!(results.pointer(field), Some(&json!(address)), "{field}");
        assert!(largest_integer(&results) <= EXACT_IN_A_DOUBLE, "{field}");
    }
}

#[test]
fn instructions_at_high_addresses_are_told_apart() {
    let results = results(&load_fixture("elf_high_addresses"));
    let blocks = results["disassembly"]["functions"][0]["basic_blocks"]
        .as_array()
        .unwrap();
    let addresses: Vec<&Value> = blocks
        .iter()
        .flat_map(|block| block["instructions"].as_array().unwrap())
        .map(|instruction| &instruction["address"])
        .collect();

    assert_eq!(addresses, ["0xffffffff8100129c", "0xffffffff8100129f"]);
}

#[test]
fn results_read_back_from_json_are_the_same() {
    let written = results(&load_fixture("elf_high_addresses"))["format"].take();
    let read: FormatResult = from_value(written.clone()).unwrap();

    assert_eq!(read.entry_point, 0xffff_ffff_8100_129c);
    assert_eq!(read.function_hints.len(), 2);
    assert_eq!(to_value(&read).unwrap(), written);
}

#[test]
fn section_named_by_a_packer_is_an_anomaly_and_names_the_packer() {
    for (section, packer) in [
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
    ] {
        let mut file = load_fixture("exports.dll");
        let name = position(&file, b".text\0\0\0");
        file[name..name + 8].fill(0);
        file[name..name + section.len()].copy_from_slice(section.as_bytes());
        let results = results(&file);
        let anomaly = json!({
            "SuspiciousSectionName": {"name": section, "reason": format!("{packer} packer")}
        });

        assert!(
            results["format"]["anomalies"]
                .as_array()
                .unwrap()
                .contains(&anomaly),
            "{section}: {}",
            results["format"]["anomalies"]
        );
        assert_eq!(results["entropy"]["packer_name"], packer, "{section}");
    }
}

#[test]
fn universal_macho_reads_like_the_slice_it_contains() {
    let thin_file = load_fixture("macho_dyld_info");
    let other_slice = vec![0u8; 64];
    let (thin, _) = analyze(&thin_file);
    let (fat, report) = analyze(&universal(&[
        (CPU_TYPE_X86_64, &thin_file),
        (CPU_TYPE_ARM64, &other_slice),
    ]));

    assert_eq!(failed_passes(&report), Vec::<&str>::new());
    assert_eq!(
        to_value(&fat.import_result).unwrap(),
        to_value(&thin.import_result).unwrap()
    );
    assert_eq!(
        to_value(&fat.disassembly_result).unwrap(),
        to_value(&thin.disassembly_result).unwrap()
    );

    let thin = thin.format_result.unwrap();
    let fat = fat.format_result.unwrap();
    assert!(fat.macho_info.unwrap().is_universal);
    assert_eq!(fat.sections.len(), thin.sections.len());
    for (inside, alone) in fat.sections.iter().zip(&thin.sections) {
        let base = if alone.raw_size > 0 {
            SLICE_ALIGNMENT as u64
        } else {
            0
        };
        assert_eq!(inside.sha256, alone.sha256, "{}", alone.name);
        assert_eq!(inside.raw_offset, alone.raw_offset + base, "{}", alone.name);
    }
    assert_eq!(fat.segments.len(), thin.segments.len());
    for (inside, alone) in fat.segments.iter().zip(&thin.segments) {
        let offset = alone.file_offset + SLICE_ALIGNMENT as u64;
        assert_eq!(inside.file_offset, offset, "{:?}", alone.name);
    }
}

#[test]
fn universal_macho_skips_a_slice_that_is_not_an_executable() {
    let thin_file = load_fixture("macho_dyld_info");
    let archive = b"!<arch>\nnot an executable".to_vec();
    let (thin, _) = analyze(&thin_file);
    let (fat, report) = analyze(&universal(&[
        (CPU_TYPE_ARM64, &archive),
        (CPU_TYPE_X86_64, &thin_file),
    ]));

    assert_eq!(failed_passes(&report), Vec::<&str>::new());
    assert_eq!(import_names(&fat), import_names(&thin));
}

#[test]
fn macho_section_that_is_zero_fill_or_emptied_has_no_file_data() {
    let mut macho = load_fixture("macho_dyld_info");
    let file_offset = position(&macho, b"__cstring\0") + MACHO_SECTION_OFFSET;
    macho[file_offset..file_offset + 4].fill(0);
    let format = analyze(&macho).0.format_result.unwrap();

    for (name, virtual_size) in [("__bss", 0x800), ("__cstring", 31)] {
        let section = format.sections.iter().find(|s| s.name == name).unwrap();
        assert_eq!(section.virtual_size, virtual_size, "{name}");
        assert_eq!(section.raw_size, 0, "{name}");
        assert_eq!(section.sha256, "", "{name}");
    }
}

#[test]
fn macho_object_sections_have_permissions_of_their_own() {
    for segment_of_the_code in ["__TEXT", "__TEXT_EXEC"] {
        let mut object = load_fixture("macho_object");
        let segment = position(&object, b"__text\0") + MACHO_SECTION_SEGMENT;
        object[segment..segment + segment_of_the_code.len()]
            .copy_from_slice(segment_of_the_code.as_bytes());
        let format = analyze(&object).0.format_result.unwrap();
        let permissions: Vec<(&str, [bool; 3])> = format
            .sections
            .iter()
            .map(|s| (s.name.as_str(), &s.permissions))
            .map(|(name, p)| (name, [p.read, p.write, p.execute]))
            .collect();

        assert_eq!(
            permissions,
            [
                ("__text", [true, false, true]),
                ("__cstring", [true, false, false]),
                ("__bss", [true, true, false]),
            ],
            "{segment_of_the_code}"
        );
    }
}

#[test]
fn macho_imports_match_the_api_tables_despite_their_underscore() {
    let (ctx, _) = analyze(&load_fixture("macho_dyld_info"));
    let imports = ctx.import_result.unwrap();
    let combinations: BTreeSet<&str> = imports
        .suspicious_combinations
        .iter()
        .map(|c| c.name.as_str())
        .collect();

    assert_eq!(imports.statistics.suspicious_count, 3);
    assert_eq!(
        combinations,
        BTreeSet::from([
            "Linux C2 Connection",
            "Linux Dynamic Loading",
            "Linux ptrace Injection",
        ])
    );
    assert!(imports.imports.iter().any(|i| i.function == "_ptrace"));
}

#[test]
fn every_macho_import_table_lists_the_same_symbols() {
    const LIBRARY: &str = "/usr/lib/libSystem.B.dylib";
    const IMPORTS: [&str; 7] = [
        "_connect",
        "_dlopen",
        "_dlsym",
        "_inet_pton",
        "_ptrace",
        "_puts",
        "_socket",
    ];
    for (fixture, library) in [
        ("macho_dyld_info", LIBRARY),
        ("macho_chained_fixups", LIBRARY),
        ("macho_object", ""),
    ] {
        let (ctx, _) = analyze(&load_fixture(fixture));
        let mut imports: Vec<(String, String)> = ctx
            .import_result
            .unwrap()
            .imports
            .into_iter()
            .filter(|i| i.function != "dyld_stub_binder")
            .map(|i| (i.function, i.library))
            .collect();
        imports.sort();

        assert_eq!(
            imports,
            IMPORTS.map(|name| (name.to_string(), library.to_string())),
            "{fixture}"
        );
    }
}

#[test]
fn every_exported_dll_function_is_disassembled() {
    let (ctx, _) = analyze(&load_fixture("exports.dll"));
    let disassembly = ctx.disassembly_result.unwrap();
    let exports = ctx.import_result.unwrap().exports;

    assert_eq!(exports.len(), 2);
    for export in exports {
        let function = disassembly
            .functions
            .iter()
            .find(|f| f.address == export.address);
        assert!(
            function.is_some_and(|f| f.instruction_count > 0),
            "{:?} at {:#x} is missing",
            export.name,
            export.address
        );
    }
}

#[test]
fn forwarded_export_is_no_function_of_this_file() {
    const ADDRESSES: [u32; 2] = [0x1000, 0x1004];
    let mut dll = load_fixture("exports.dll");
    let sections = analyze(&dll).0.format_result.unwrap().sections;
    let rdata = sections.iter().find(|s| s.name == ".rdata").unwrap();
    let name = position(&dll, b"exports.dll\0") as u64;
    let forwarder = (name - rdata.raw_offset + rdata.virtual_address) as u32;
    let second = position(&dll, &ADDRESSES.map(u32::to_le_bytes).concat()) + 4;
    dll[second..second + 4].copy_from_slice(&forwarder.to_le_bytes());
    let (ctx, _) = analyze(&dll);
    let export = &ctx.import_result.as_ref().unwrap().exports[1];

    assert_eq!(export.forward_target.as_deref(), Some("exports!dll"));
    assert!(export.is_forwarded);
    assert_eq!(ctx.format_result.unwrap().function_hints, [0x1000]);
}

#[test]
fn pe_with_an_unusable_debug_directory_is_still_analyzed() {
    const DATA_DIRECTORIES: usize = PE_OPTIONAL_HEADER + 24 + 88;
    const DEBUG_DIRECTORY: usize = 6;
    let intact = load_fixture("exports.dll");
    let directory = pe_header(&intact) + DATA_DIRECTORIES + DEBUG_DIRECTORY * 8;
    let mut damaged = intact.clone();
    damaged[directory..directory + 4].copy_from_slice(&0x7fff_0000u32.to_le_bytes());
    damaged[directory + 4..directory + 8].copy_from_slice(&0x1cu32.to_le_bytes());
    let (expected, _) = analyze(&intact);
    let (ctx, report) = analyze(&damaged);

    assert_eq!(failed_passes(&report), Vec::<&str>::new());
    assert_eq!(
        to_value(&ctx.disassembly_result).unwrap(),
        to_value(&expected.disassembly_result).unwrap()
    );
    let anomalies = to_value(&ctx.format_result.unwrap().anomalies).unwrap();
    assert!(
        anomalies.to_string().contains("debug directory"),
        "{anomalies}"
    );
}

#[test]
fn parser_panic_costs_only_the_passes_that_need_the_parser() {
    let (ctx, report) = analyze(&load_fixture("tls_out_of_range.dll"));

    assert_eq!(
        failed_passes(&report),
        ["format", "imports", "entropy", "disasm"]
    );
    assert!(
        ctx.string_result
            .unwrap()
            .strings
            .iter()
            .any(|s| s.value == "cmd.exe /c whoami")
    );
    assert!(ctx.threat_result.is_some());
}

#[test]
fn binary_that_cannot_be_parsed_gets_no_verdict() {
    let mut truncated = load_fixture("hello_elf");
    truncated.truncate(0x50);
    let (ctx, report) = analyze(&truncated);
    let threat = ctx.threat_result.unwrap();

    assert_eq!(
        failed_passes(&report),
        ["format", "imports", "entropy", "disasm"]
    );
    assert_eq!(threat.risk_level.to_string(), "UNKNOWN");
    assert!(!threat.summary.contains("BENIGN"), "{}", threat.summary);
    assert!(threat.summary.contains("format"), "{}", threat.summary);
}

#[test]
fn upx_packed_elf_is_reported_as_packed() {
    let (ctx, _) = analyze(&load_fixture("hello_elf_upx"));
    let format = ctx.format_result.unwrap();
    let entropy = ctx.entropy_result.unwrap();
    let disassembly = ctx.disassembly_result.unwrap();

    assert!(format.sections.is_empty());
    assert!(entropy.packing_detected);
    assert_eq!(entropy.packer_name.as_deref(), Some("UPX"));
    assert!(entropy.sections.iter().any(|s| s.entropy > 7.0));
    assert!(disassembly.total_functions > 0);
    assert_ne!(
        ctx.threat_result.unwrap().risk_level.to_string(),
        "BENIGN",
        "a packed file with no other findings is still not clean"
    );
}

#[test]
fn elf_without_section_headers_is_measured_and_disassembled() {
    let (ctx, report) = analyze(&without_section_table(load_fixture("hello_elf_stripped")));
    let entropy = ctx.entropy_result.unwrap();
    let code = entropy
        .sections
        .iter()
        .find(|s| s.name == "LOAD[3]")
        .unwrap();

    assert_eq!(failed_passes(&report), Vec::<&str>::new());
    assert!(ctx.format_result.unwrap().sections.is_empty());
    assert!(!entropy.packing_detected);
    assert_eq!(entropy.sections.len(), 4);
    assert_ne!(code.classification, EntropyClassification::Encrypted);
    assert!(ctx.disassembly_result.unwrap().total_functions > 0);
    assert!(
        ctx.string_result
            .unwrap()
            .strings
            .iter()
            .any(|s| s.section.as_deref() == Some("LOAD[4]"))
    );
}

#[test]
fn entry_point_that_no_section_covers_is_disassembled_from_its_segment() {
    const SIZE_AFTER_ADDRESS_AND_OFFSET: usize = 16;
    let mut elf = load_fixture("hello_elf");
    let (intact, _) = analyze(&elf);
    let sections = intact.format_result.unwrap().sections;
    let text = sections.iter().find(|s| s.name == ".text").unwrap();
    let place = [text.virtual_address, text.raw_offset].map(u64::to_le_bytes);
    let size = position(&elf, &place.concat()) + SIZE_AFTER_ADDRESS_AND_OFFSET;
    elf[size..size + 8].fill(0);
    let (ctx, _) = analyze(&elf);

    assert_eq!(
        to_value(&ctx.disassembly_result.unwrap().functions[0]).unwrap(),
        to_value(&intact.disassembly_result.unwrap().functions[0]).unwrap()
    );
}

#[test]
fn elf_with_an_unusable_section_table_is_still_analyzed() {
    let intact = load_fixture("hello_elf");
    let mut damaged = intact.clone();
    damaged[ELF_SHOFF..ELF_SHOFF + 8].copy_from_slice(&0x7fff_ffffu64.to_le_bytes());
    let (expected, _) = analyze(&intact);
    let (ctx, report) = analyze(&damaged);

    assert_eq!(failed_passes(&report), Vec::<&str>::new());
    assert_eq!(import_names(&ctx), import_names(&expected));
    assert!(ctx.disassembly_result.unwrap().total_functions > 0);
    assert_ne!(ctx.threat_result.unwrap().risk_level.to_string(), "UNKNOWN");

    let anomalies = to_value(&ctx.format_result.unwrap().anomalies).unwrap();
    assert!(
        anomalies.to_string().contains("section headers"),
        "{anomalies}"
    );
}

#[test]
fn elf_hardening_flags_match_what_the_linker_was_told() {
    for (fixture, is_pie, bind_now, stack_executable) in [
        ("hello_elf", true, false, false),
        ("elf_static_pie", true, true, false),
        ("libexports.so", false, false, false),
        ("elf_i386_no_stack_header", false, false, true),
        ("elf_arm_no_stack_header", false, false, true),
    ] {
        let format = analyze(&load_fixture(fixture)).0.format_result.unwrap();
        let elf = format.elf_info.unwrap();

        assert_eq!(format.is_pie, is_pie, "{fixture}");
        assert_eq!(elf.bind_now, bind_now, "{fixture}");
        assert_eq!(elf.stack_executable, stack_executable, "{fixture}");
        assert!(elf.gnu_relro, "{fixture}");
    }
}

#[test]
fn missing_stack_header_changes_nothing_for_64_bit_programs_and_object_files() {
    let mut program = load_fixture("hello_elf");
    let header = program_header(&program, PT_GNU_STACK);
    program[header..header + 4].copy_from_slice(&PT_NULL.to_le_bytes());
    let mut object = load_fixture("elf_i386_no_stack_header");
    object[ELF_TYPE] = ET_REL;

    for file in [program, object] {
        let format = analyze(&file).0.format_result.unwrap();
        assert!(!format.elf_info.unwrap().stack_executable);
    }
}

#[test]
fn padded_interpreter_path_ends_at_its_first_nul() {
    let mut elf = load_fixture("hello_elf");
    let header = program_header(&elf, PT_INTERP);
    elf[header + P_FILESZ] += 1;
    let format = analyze(&elf).0.format_result.unwrap();

    assert_eq!(
        format.elf_info.unwrap().interpreter.as_deref(),
        Some("/lib64/ld-linux-x86-64.so.2")
    );
}

#[test]
fn tls_callbacks_are_counted() {
    let (ctx, _) = analyze(&load_fixture("tls_callbacks.dll"));
    let format = ctx.format_result.as_ref().unwrap();
    let anomalies = to_value(&format.anomalies).unwrap();

    assert_eq!(format.pe_info.as_ref().unwrap().tls_callback_count, 2);
    assert!(
        anomalies
            .as_array()
            .unwrap()
            .contains(&json!({"TlsCallbacksPresent": {"count": 2}})),
        "{anomalies}"
    );
    assert_eq!(
        scored_rules(&ctx, ENTRY_POINT),
        ["+3 TLS callbacks present | 2 callbacks"]
    );
}

#[test]
fn tls_directory_without_callbacks_is_ordinary() {
    let (ctx, _) = analyze(&load_fixture("tls_no_callbacks.dll"));
    let format = ctx.format_result.as_ref().unwrap();
    let anomalies = to_value(&format.anomalies).unwrap().to_string();

    assert_eq!(format.pe_info.as_ref().unwrap().tls_callback_count, 0);
    assert!(!anomalies.contains("Tls"), "{anomalies}");
    assert_eq!(scored_rules(&ctx, ENTRY_POINT), NOTHING);
}

#[test]
fn usual_and_missing_entry_points_are_ordinary() {
    for fixture in COMPILED_FILES {
        let (ctx, _) = analyze(&load_fixture(fixture));
        let anomalies = to_value(&ctx.format_result.as_ref().unwrap().anomalies)
            .unwrap()
            .to_string();

        assert_eq!(scored_rules(&ctx, ENTRY_POINT), NOTHING, "{fixture}");
        assert!(!anomalies.contains("EntryPoint"), "{fixture}: {anomalies}");
    }
}

#[test]
fn moved_entry_point_is_reported_with_the_section_it_is_in() {
    const UNMAPPED: u64 = 0x7fff_0000;
    let elf = load_fixture("hello_elf");
    let sections = analyze(&elf).0.format_result.unwrap().sections;
    let address = |name: &str| {
        let section = sections.iter().find(|s| s.name == name).unwrap();
        section.virtual_address
    };
    let (fini, bss) = (address(".fini"), address(".bss"));

    for (entry_point, expected) in [
        (
            fini,
            vec![format!(
                "+5 EP outside .text section | EP=0x{fini:x} in section '.fini'"
            )],
        ),
        (
            bss,
            vec![
                format!("+5 EP outside .text section | EP=0x{bss:x} in section '.bss'"),
                format!("+5 EP in last section | EP=0x{bss:x} in last section '.bss'"),
            ],
        ),
        (
            UNMAPPED,
            vec!["+7 EP outside all sections | EP=0x7fff0000 not in any section".into()],
        ),
    ] {
        let moved = with_entry_point(elf.clone(), entry_point);
        assert_eq!(scored_rules(&analyze(&moved).0, ENTRY_POINT), expected);
    }
}

#[test]
fn compiled_files_have_no_packing_or_section_findings() {
    for fixture in COMPILED_FILES.into_iter().chain(["tls_callbacks.dll"]) {
        let (ctx, _) = analyze(&load_fixture(fixture));
        let flagged: Vec<String> = ctx
            .entropy_result
            .as_ref()
            .unwrap()
            .sections
            .iter()
            .filter(|s| s.is_anomalous)
            .map(|s| s.name.clone())
            .collect();

        assert_eq!(scored_rules(&ctx, PACKING), NOTHING, "{fixture}");
        assert_eq!(scored_rules(&ctx, SECTIONS), NOTHING, "{fixture}");
        assert_eq!(flagged, NOTHING, "{fixture}");
    }
}
