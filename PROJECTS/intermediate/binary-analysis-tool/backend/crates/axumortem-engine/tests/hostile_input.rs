// ©AngelaMos | 2026
// hostile_input.rs
//
// Engine tests against files built to exhaust the analyzer
//
// Every length, count, and offset in a binary is written by
// whoever made it, so none of them may decide how much memory
// or time the analysis takes. macho() builds a minimal
// executable around bind opcodes, an export trie, and a symbol
// count. dynamic_elf() builds an ELF whose dynamic symbols all
// point at one name, which can be very long. The other tests
// stretch hello_elf with overlapping section headers and with
// data that is nothing but strings, or point the imports of
// exports.dll at a name that is in none of its sections, so
// that the error of the parser quotes the whole section table.
//
// Connects to:
//   common/mod.rs   - fixture loading, engine run
//   formats/dyld.rs - bind opcode and export trie readers

mod common;

use std::time::{Duration, Instant};

use axumortem_engine::context::AnalysisContext;
use common::{
    ELF_SHNUM, ELF_SHOFF, ELF_SHSTRNDX, analyze, failed_passes, import_names, load_fixture,
    pe_header,
};

const PROMPT: Duration = Duration::from_secs(10);
const LONGEST_STORED_TEXT: usize = 1024;

const LC_SYMTAB: u32 = 0x2;
const LC_LOAD_DYLIB: u32 = 0xc;
const LC_SEGMENT_64: u32 = 0x19;
const LC_DYLD_INFO_ONLY: u32 = 0x8000_0022;

const TEXT_SEGMENT: [u32; 16] = [
    u32::from_le_bytes(*b"__TE"),
    u32::from_le_bytes(*b"XT\0\0"),
    0,
    0,
    0,
    1,
    0x1000,
    0,
    0,
    0,
    0,
    0,
    5,
    5,
    0,
    0,
];

const BIND_ORDINAL_1: u8 = 0x11;
const BIND_ORDINAL_15: u8 = 0x1f;
const BIND_SYMBOL: u8 = 0x40;
const BIND_TYPE_POINTER: u8 = 0x51;
const BIND_SEGMENT_0: u8 = 0x70;
const BIND_SEGMENT_14: u8 = 0x7e;
const BIND_ONCE: u8 = 0x90;
const BIND_REPEATED: u8 = 0xc0;

const IMPORTED_SYMBOL: [u32; 6] = [1, 0x12, 0, 0, 0, 0];
const EXPORTED_SYMBOL: [u32; 6] = [1, 0x1_0012, 0x1000, 0, 0, 0];

fn le_bytes(fields: &[u32]) -> Vec<u8> {
    fields
        .iter()
        .flat_map(|field| field.to_le_bytes())
        .collect()
}

fn uleb(mut value: u64, width: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    while value > 0x7f || bytes.len() + 1 < width {
        bytes.push(value as u8 | 0x80);
        value >>= 7;
    }
    bytes.push(value as u8);
    bytes
}

fn command(id: u32, fields: &[u32], tail: &[u8]) -> Vec<u8> {
    let size = 8 + 4 * fields.len() + tail.len();
    [
        le_bytes(&[id, size as u32]),
        le_bytes(fields),
        tail.to_vec(),
    ]
    .concat()
}

fn macho(binds: &[u8], trie: &[u8], symbol_count: u32) -> Vec<u8> {
    const TABLES: usize = 32 + 72 + 40 + 24 + 48;
    let trie_offset = (TABLES + binds.len()) as u32;
    let end = trie_offset + trie.len() as u32;
    let dyld_info = [
        0,
        0,
        TABLES as u32,
        binds.len() as u32,
        0,
        0,
        0,
        0,
        trie_offset,
        trie.len() as u32,
    ];
    let commands = [
        command(LC_SEGMENT_64, &TEXT_SEGMENT, &[]),
        command(LC_LOAD_DYLIB, &[24, 2, 0, 0], b"/usr/lib/libX\0\0\0"),
        command(LC_SYMTAB, &[end, symbol_count, end, 0], &[]),
        command(LC_DYLD_INFO_ONLY, &dyld_info, &[]),
    ]
    .concat();
    let size = commands.len() as u32;
    let header = le_bytes(&[0xfeed_facf, 0x0100_0007, 3, 2, 4, size, 0x85, 0]);
    let file = [header, commands, binds.to_vec(), trie.to_vec()].concat();
    assert_eq!(file.len(), end as usize);
    file
}

fn bind(ordinal: u8, name: &str, segment: u8, operation: &[u8]) -> Vec<u8> {
    [
        &[ordinal, BIND_SYMBOL],
        name.as_bytes(),
        &[0, BIND_TYPE_POINTER, segment, 0],
        operation,
    ]
    .concat()
}

fn export_names(trie: &[u8]) -> Vec<String> {
    let (ctx, report) = analyze(&macho(&[], trie, 0));
    assert_eq!(failed_passes(&report), Vec::<&str>::new());
    ctx.import_result
        .unwrap()
        .exports
        .into_iter()
        .filter_map(|export| export.name)
        .collect()
}

#[test]
fn symbol_is_one_import_however_often_it_is_bound() {
    let repeat = [vec![BIND_REPEATED], uleb(1 << 40, 0), uleb(0, 0)].concat();
    let binds = [
        bind(BIND_ORDINAL_1, "_first", BIND_SEGMENT_0, &repeat),
        bind(BIND_ORDINAL_1, "_second", BIND_SEGMENT_0, &[BIND_ONCE]),
        bind(BIND_ORDINAL_1, "_first", BIND_SEGMENT_0, &[BIND_ONCE]),
    ]
    .concat();
    let (ctx, report) = analyze(&macho(&binds, &[], 0));

    assert_eq!(failed_passes(&report), Vec::<&str>::new());
    assert_eq!(import_names(&ctx), ["_first", "_second"]);
}

#[test]
fn bind_to_a_missing_segment_or_library_keeps_the_import() {
    let binds = [
        bind(BIND_ORDINAL_1, "_a", BIND_SEGMENT_14, &[BIND_ONCE]),
        bind(BIND_ORDINAL_15, "_b", BIND_SEGMENT_0, &[BIND_ONCE]),
    ]
    .concat();
    let (ctx, report) = analyze(&macho(&binds, &[], 0));
    let imports = ctx.import_result.unwrap().imports;

    assert_eq!(failed_passes(&report), Vec::<&str>::new());
    assert_eq!(imports.len(), 2);
    assert_eq!(imports[0].library, "/usr/lib/libX");
    assert_eq!(imports[0].address, None);
    assert_eq!(imports[1].library, "");
}

#[test]
fn export_trie_that_points_back_at_its_root_ends() {
    assert!(export_names(b"\0\x01a\0\0").is_empty());
}

#[test]
fn export_trie_deeper_than_the_stack_is_walked() {
    const DEPTH: usize = 200_000;
    const NODE_SIZE: usize = 8;
    let mut trie = Vec::new();
    for level in 1..=DEPTH {
        trie.extend([0, 1, b'a', 0]);
        trie.extend(uleb((level * NODE_SIZE) as u64, 4));
    }
    trie.extend([2, 0, 0x10, 0]);
    let names = export_names(&trie);

    assert_eq!(names.len(), 1);
    assert_eq!(names[0].len(), LONGEST_STORED_TEXT);
}

#[test]
fn export_names_do_not_repeat_a_long_prefix_in_full() {
    const PREFIX: usize = 400_000;
    const CHILDREN: usize = 90;
    const CHILD_SIZE: usize = 6;
    let node = 2 + PREFIX + 1 + 4;
    let leaf = node + 2 + CHILDREN * CHILD_SIZE;
    let mut trie = vec![0, 1];
    trie.resize(2 + PREFIX, b'p');
    trie.push(0);
    trie.extend(uleb(node as u64, 4));
    trie.extend([0, CHILDREN as u8]);
    for child in 0..CHILDREN {
        trie.extend([b'!' + child as u8, 0]);
        trie.extend(uleb((leaf + child * 4) as u64, 4));
    }
    trie.extend([2, 0, 0x10, 0].repeat(CHILDREN));
    let names = export_names(&trie);

    assert_eq!(names.len(), CHILDREN);
    assert!(names.iter().all(|n| n.len() == LONGEST_STORED_TEXT));
}

#[test]
fn symbol_count_beyond_the_file_is_ignored() {
    let started = Instant::now();
    let (ctx, report) = analyze(&macho(&[], &[], u32::MAX));

    assert_eq!(failed_passes(&report), Vec::<&str>::new());
    assert!(ctx.format_result.unwrap().is_stripped);
    assert!(started.elapsed() < PROMPT);
}

#[test]
fn overlapping_sections_are_measured_without_reading_them_all() {
    const SECTIONS: u16 = 400;
    const FILE_SIZE: usize = 0x1_0000;
    const SECTION_HEADER_SIZE: usize = 64;
    const SHT_PROGBITS: u32 = 1;
    let mut elf = load_fixture("hello_elf");
    elf.resize(FILE_SIZE, 0xa5);
    elf[ELF_SHOFF..ELF_SHOFF + 8].copy_from_slice(&(FILE_SIZE as u64).to_le_bytes());
    elf[ELF_SHNUM..ELF_SHNUM + 2].copy_from_slice(&(SECTIONS + 1).to_le_bytes());
    elf[ELF_SHSTRNDX..ELF_SHSTRNDX + 2].fill(0);
    elf.extend([0; SECTION_HEADER_SIZE]);
    for start in 0..u64::from(SECTIONS) {
        elf.extend(le_bytes(&[0, SHT_PROGBITS]));
        for field in [0, 0, start, FILE_SIZE as u64 - start, 0, 1, 0] {
            elf.extend(field.to_le_bytes());
        }
    }
    let (ctx, report) = analyze(&elf);
    let sections = ctx.format_result.unwrap().sections;
    let entropy = ctx.entropy_result.unwrap();

    assert_eq!(failed_passes(&report), Vec::<&str>::new());
    assert_eq!(sections.len(), usize::from(SECTIONS));
    assert!(sections.iter().filter(|s| !s.sha256.is_empty()).count() < 10);
    assert!(
        entropy.sections.iter().all(|s| s.entropy > 1.0),
        "every section still has its entropy"
    );
}

fn dynamic_elf(symbol: [u32; 6], symbols: usize, name_length: usize) -> Vec<u8> {
    const STRINGS: u64 = 64 + 2 * 56;
    const ENTRIES: u64 = 7;
    let strings = [vec![0], vec![b'n'; name_length], vec![0]].concat();
    let symbol_table = STRINGS + strings.len() as u64;
    let hash_table = symbol_table + 24 * (symbols as u64 + 1);
    let dynamic = hash_table + 8;
    let end = dynamic + 16 * ENTRIES;
    let quads = |fields: &[u64]| -> Vec<u8> {
        fields
            .iter()
            .flat_map(|field| field.to_le_bytes())
            .collect()
    };
    let program_header = |kind, offset, length| {
        [
            le_bytes(&[kind, 6]),
            quads(&[offset, offset, offset, length, length, 8]),
        ]
        .concat()
    };

    [
        b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0".to_vec(),
        le_bytes(&[3 | 62 << 16, 1]),
        quads(&[0, 64, 0]),
        le_bytes(&[0, 64 | 56 << 16, 2 | 64 << 16, 0]),
        program_header(1, 0, end),
        program_header(2, dynamic, 16 * ENTRIES),
        strings,
        vec![0; 24],
        le_bytes(&symbol).repeat(symbols),
        le_bytes(&[1, symbols as u32 + 1]),
        quads(&[5, STRINGS, 10, name_length as u64 + 2]),
        quads(&[6, symbol_table, 11, 24, 4, hash_table, 1, 1, 0, 0]),
    ]
    .concat()
}

#[test]
fn symbols_that_share_one_long_name_store_only_its_start() {
    let (ctx, report) = analyze(&dynamic_elf(IMPORTED_SYMBOL, 500, 200_000));
    let imports = ctx.import_result.unwrap();
    let elf = ctx.format_result.unwrap().elf_info.unwrap();

    assert_eq!(failed_passes(&report), Vec::<&str>::new());
    assert_eq!(imports.imports.len(), 500);
    assert!(
        imports
            .imports
            .iter()
            .all(|i| i.function.len() == LONGEST_STORED_TEXT)
    );
    assert_eq!(imports.libraries[0].len(), LONGEST_STORED_TEXT);
    assert_eq!(elf.needed_libraries[0].len(), LONGEST_STORED_TEXT);
}

#[test]
fn exports_are_counted_in_full_and_listed_in_part() {
    const LONGEST_LIST: usize = 20_000;
    let (ctx, report) = analyze(&dynamic_elf(EXPORTED_SYMBOL, LONGEST_LIST + 1, 1));
    let imports = ctx.import_result.unwrap();

    assert_eq!(failed_passes(&report), Vec::<&str>::new());
    assert_eq!(imports.statistics.total_exports, LONGEST_LIST + 1);
    assert_eq!(imports.exports.len(), LONGEST_LIST);
}

#[test]
fn error_that_quotes_a_whole_table_is_stored_in_part() {
    const SECTION_COUNT: usize = 6;
    const ROOM_FOR_SECTIONS: u8 = 16;
    const IMPORT_DIRECTORY: usize = 24 + 112 + 8;
    const FREE_SPACE: usize = 0x700;
    const FREE_SPACE_ADDRESS: u32 = 0x2100;
    const NO_SECTION_HAS_THIS: u32 = 0x7fff_0000;
    let mut pe = load_fixture("exports.dll");
    let header = pe_header(&pe);
    pe[header + SECTION_COUNT] = ROOM_FOR_SECTIONS;
    pe[header + IMPORT_DIRECTORY..][..8].copy_from_slice(&le_bytes(&[FREE_SPACE_ADDRESS, 40]));
    pe[FREE_SPACE..][..20].copy_from_slice(&le_bytes(&[
        FREE_SPACE_ADDRESS,
        0,
        0,
        NO_SECTION_HAS_THIS,
        FREE_SPACE_ADDRESS,
    ]));
    let (_, report) = analyze(&pe);

    for pass in &report.failed_passes()[..2] {
        let error = pass.error_message.as_deref().unwrap();
        assert!(error.starts_with("invalid binary: Malformed entity: Cannot find name"));
        assert_eq!(error.len(), LONGEST_STORED_TEXT, "{}", pass.name);
    }
}

#[test]
fn string_dense_file_is_counted_in_full_and_stored_in_part() {
    const STRINGS: usize = 150_000;
    let mut data = load_fixture("hello_elf");
    let (baseline, _) = analyze(&data);
    data.push(0);
    for i in 0..STRINGS {
        data.extend(format!("s{i:06}\0").into_bytes());
    }
    data.extend(b"/bin/sh -c id\0");
    let (ctx, _) = analyze(&data);
    let before = baseline.string_result.unwrap().statistics.total;
    let strings = ctx.string_result.unwrap();

    assert_eq!(strings.statistics.total, before + STRINGS + 1);
    assert!(strings.strings.len() < STRINGS / 2);
    assert!(strings.strings.iter().any(|s| s.value == "/bin/sh -c id"));
    assert!(strings.strings.is_sorted_by_key(|s| s.offset));
    assert!(serde_json::to_string(&strings).unwrap().len() < 10_000_000);
}

fn string_rules(ctx: &AnalysisContext) -> Vec<(String, u32, String)> {
    let string_categories = [
        "Import/API Analysis",
        "String Analysis",
        "Anti-Analysis Indicators",
    ];
    ctx.threat_result
        .as_ref()
        .unwrap()
        .categories
        .iter()
        .filter(|category| string_categories.contains(&category.name.as_str()))
        .flat_map(|category| &category.details)
        .map(|rule| (rule.rule.clone(), rule.points, rule.evidence.clone()))
        .collect()
}

#[test]
fn harmless_strings_cannot_displace_the_evidence() {
    const PADDING: usize = 2_000;
    let evidence = [
        "http://c2.example.ru/gate",
        "cmd.exe /c whoami",
        "/etc/cron.d/updater",
        "TVqQAAMAAAAEAAAA//8AALgAAAA=",
        "WriteProcessMemory",
        "IsDebuggerPresent",
        "NtQueryInformationProcess",
        "VMware Tools",
        "cuckoo",
        "TracerPid:",
        "/proc/self/maps",
    ];
    let mut data = load_fixture("hello_elf");
    for text in evidence {
        data.push(0);
        data.extend(text.as_bytes());
    }
    let (plain, _) = analyze(&data);
    for i in 0..PADDING {
        data.push(0);
        data.extend(format!("Aa{i:06}").repeat(512).into_bytes());
    }
    let (padded, _) = analyze(&data);

    assert_eq!(string_rules(&plain).len(), 11);
    assert_eq!(string_rules(&padded), string_rules(&plain));
    let stored = padded.string_result.unwrap().strings;
    for text in evidence {
        assert!(stored.iter().any(|s| s.value == text), "{text}");
    }
}
