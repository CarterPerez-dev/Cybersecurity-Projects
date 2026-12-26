// ©AngelaMos | 2026
// strings.rs
//
// String extraction and categorization pass
//
// StringPass depends on format and extracts printable
// strings from raw binary data in both ASCII and UTF-16LE
// encodings with a minimum length of 4 characters.
// extract_ascii scans for contiguous runs of printable
// bytes (0x20-0x7E, tab, newline, CR), while
// extract_utf16le decodes runs of little-endian wide
// characters at any file offset, odd ones included. Each
// extracted string is classified into one of 14
// StringCategory values by a priority-ordered classifier
// chain: Url (http/https/ftp prefixes), IpAddress (dotted
// quad validation), RegistryKey (HKEY_/HKLM/HKCU prefixes,
// or PersistencePath when the key is an autostart one),
// ShellCommand (cmd.exe, powershell, /bin/sh indicators),
// PersistencePath (Run keys, cron, systemd, LaunchAgents),
// AntiAnalysis (VMware, VirtualBox, QEMU, debugger, Wine
// detection), PackerSignature (UPX!, MPRESS, Themida,
// VMProtect), SuspiciousApi (matched against the 22
// SUSPICIOUS_APIS from imports.rs, suffixes included),
// DebugArtifact (/rustc/, .pdb, _ZN, DWARF), FilePath
// (Windows drive letters, UNC paths, Unix prefixes),
// CryptoWallet (BTC base58check and ETH 0x-prefixed
// addresses), Email (local@domain.tld validation),
// EncodedData (whole base64 blocks, minimum 20 chars, that
// are more than letters), or Generic. Seven categories are
// flagged as suspicious. StringCollector counts every
// string in the statistics and notes every phrase the
// threat score looks for, but stores only MAX_STORED_BYTES
// of text, since a 50 MB file can hold millions of strings.
// The first string of each category and the first with each
// scored phrase always stay, so that padding cannot hide
// what the score is based on. After those, suspicious
// strings and URLs are dropped last, and among equals the
// longer one stays. find_section attributes each stored
// string to its containing binary section by file offset.
// Unit tests verify minimum length filtering, UTF-16LE
// extraction, the storage limits, all 14 category
// classifiers, suspicious flag mapping, ELF string
// extraction, context population, and section attribution.
//
// Connects to:
//   pass.rs           - AnalysisPass trait, Sealed
//   context.rs        - AnalysisContext
//   formats/mod.rs    - SectionInfo, analysis_regions
//   passes/imports.rs - SUSPICIOUS_APIS, matches_api
//   passes/threat.rs  - scored_phrases
//   types.rs          - StringCategory, StringEncoding

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::context::AnalysisContext;
use crate::error::EngineError;
use crate::formats::SectionInfo;
use crate::pass::{AnalysisPass, Sealed};
use crate::passes::imports::{SUSPICIOUS_APIS, matches_api};
use crate::passes::threat::{
    PROC_SELF_FILES, SANDBOX_STRINGS, TRACER_PID, VBOX_FIRMWARE, VM_STRINGS, scored_phrases,
};
use crate::types::{StringCategory, StringEncoding};

const MIN_STRING_LENGTH: usize = 4;
const MAX_STORED_LENGTH: usize = 4_096;
const MAX_STORED_BYTES: usize = 8_388_608;
const STORED_STRING_OVERHEAD: usize = 128;

const PRINTABLE_MIN: u8 = 0x20;
const PRINTABLE_MAX: u8 = 0x7E;
const TAB: u8 = 0x09;
const NEWLINE: u8 = 0x0A;
const CARRIAGE_RETURN: u8 = 0x0D;

const SUSPICIOUS_CATEGORIES: &[StringCategory] = &[
    StringCategory::SuspiciousApi,
    StringCategory::PackerSignature,
    StringCategory::AntiAnalysis,
    StringCategory::PersistencePath,
    StringCategory::EncodedData,
    StringCategory::ShellCommand,
    StringCategory::CryptoWallet,
];

const URL_PREFIXES: &[&str] = &["http://", "https://", "ftp://"];

const UNIX_PATH_PREFIXES: &[&str] = &[
    "/etc/", "/tmp/", "/var/", "/bin/", "/usr/", "/dev/", "/proc/", "/sys/", "/opt/", "/home/",
    "/root/", "/lib/", "/sbin/",
];

const REGISTRY_PREFIXES: &[&str] = &["HKEY_", "HKLM\\", "HKCU\\", "HKCR\\", "HKCC\\", "HKU\\"];

const SHELL_INDICATORS: &[&str] = &[
    "cmd.exe",
    "cmd /c",
    "cmd /k",
    "powershell",
    "pwsh",
    "/bin/sh",
    "/bin/bash",
    "/bin/zsh",
    "bash -c",
    "sh -c",
    "| bash",
    "|bash",
    "| /bin/sh",
    "|/bin/sh",
    "| /bin/bash",
    "|/bin/bash",
];

const PACKER_SIGNATURES: &[&str] = &[
    "UPX!",
    ".MPRESS",
    ".themida",
    ".vmp0",
    ".vmp1",
    ".vmp2",
    ".enigma",
    "PECompact2",
    ".aspack",
    "MEW ",
];

const DEBUG_ARTIFACTS: &[&str] = &[
    "/rustc/",
    ".cargo/registry/",
    "panicked at",
    ".pdb",
    "_ZN",
    ".debug_",
    "DWARF",
];

const ANALYSIS_TOOLS: &[&str] = &[
    "x64dbg",
    "x32dbg",
    "ollydbg",
    "ida pro",
    "ghidra",
    "immunity",
    "sbiedll",
    "dbghelp",
    "wine_get_unix_file_name",
];

const ANTI_ANALYSIS_INDICATORS: &[&[&str]] = &[
    VM_STRINGS,
    SANDBOX_STRINGS,
    PROC_SELF_FILES,
    TRACER_PID,
    ANALYSIS_TOOLS,
];

const AUTOSTART_REGISTRY_KEY: &str = "currentversion\\run";

const PERSISTENCE_PATHS: &[&str] = &[
    "/etc/cron",
    "/etc/init.d/",
    "/etc/systemd/",
    ".bashrc",
    ".bash_profile",
    ".profile",
    "/etc/rc.local",
    "crontab",
    "launchd",
    "LaunchAgents",
    "LaunchDaemons",
    ".config/autostart",
];

const BASE64_CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

const BASE64_MIN_LENGTH: usize = 20;
const BASE64_BLOCK: usize = 4;
const BASE64_MAX_PADDING: usize = 2;

const IP_OCTET_MAX: u32 = 255;
const IP_OCTET_COUNT: usize = 4;

const BTC_MIN_LENGTH: usize = 26;
const BTC_MAX_LENGTH: usize = 35;
const ETH_ADDRESS_LENGTH: usize = 42;
const ETH_PREFIX: &str = "0x";
const ETH_HEX_DIGITS: usize = 40;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StringResult {
    pub strings: Vec<ExtractedString>,
    pub statistics: StringStatistics,
    #[serde(skip)]
    pub scored_phrases: HashSet<&'static str>,
}

impl StringResult {
    pub fn has_category(&self, category: &StringCategory) -> bool {
        self.statistics.by_category.contains_key(category)
    }

    pub fn mentions_any(&self, phrases: &[&str]) -> bool {
        phrases.iter().any(|p| self.scored_phrases.contains(p))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractedString {
    pub value: String,
    pub offset: u64,
    pub encoding: StringEncoding,
    pub length: usize,
    pub category: StringCategory,
    pub is_suspicious: bool,
    pub section: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StringStatistics {
    pub total: usize,
    pub by_encoding: HashMap<StringEncoding, usize>,
    pub by_category: HashMap<StringCategory, usize>,
    pub suspicious_count: usize,
}

pub struct StringPass;

impl Sealed for StringPass {}

impl AnalysisPass for StringPass {
    fn name(&self) -> &'static str {
        "strings"
    }

    fn dependencies(&self) -> &[&'static str] {
        &["format"]
    }

    fn run(&self, ctx: &mut AnalysisContext) -> Result<(), EngineError> {
        let regions = ctx.format_result.as_ref().map(|fr| fr.analysis_regions());
        let result = extract_strings(ctx.data(), regions.as_deref());
        ctx.string_result = Some(result);
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Priority {
    Ordinary,
    Notable,
    Evidence,
    FirstOfItsKind,
}

struct StringCollector {
    statistics: StringStatistics,
    scored_phrases: HashSet<&'static str>,
    stored: BTreeMap<(Priority, usize, Reverse<u64>), ExtractedString>,
    stored_bytes: usize,
}

impl StringCollector {
    fn new() -> Self {
        Self {
            statistics: StringStatistics {
                total: 0,
                by_encoding: HashMap::new(),
                by_category: HashMap::new(),
                suspicious_count: 0,
            },
            scored_phrases: HashSet::new(),
            stored: BTreeMap::new(),
            stored_bytes: 0,
        }
    }

    fn add(&mut self, value: &str, offset: u64, encoding: StringEncoding) {
        let category = classify(value);
        let is_suspicious = is_category_suspicious(&category);
        let phrases = scored_phrases(value, &category);
        let statistics = &mut self.statistics;
        let is_first_of_its_kind = !statistics.by_category.contains_key(&category)
            || phrases.iter().any(|p| !self.scored_phrases.contains(p));
        statistics.total += 1;
        statistics.suspicious_count += usize::from(is_suspicious);
        *statistics.by_encoding.entry(encoding.clone()).or_insert(0) += 1;
        *statistics.by_category.entry(category.clone()).or_insert(0) += 1;

        let priority = if is_first_of_its_kind {
            Priority::FirstOfItsKind
        } else if is_suspicious || category == StringCategory::Url || !phrases.is_empty() {
            Priority::Evidence
        } else if category == StringCategory::Generic {
            Priority::Ordinary
        } else {
            Priority::Notable
        };
        self.scored_phrases.extend(phrases);

        let length = value.len();
        let rank = (priority, length, Reverse(offset));
        let is_full = self.stored_bytes >= MAX_STORED_BYTES - STORED_STRING_OVERHEAD;
        if is_full && self.stored.keys().next().is_some_and(|last| rank < *last) {
            return;
        }

        let value = value[..value.floor_char_boundary(MAX_STORED_LENGTH)].to_string();
        self.stored_bytes += value.len() + STORED_STRING_OVERHEAD;
        self.stored.insert(
            rank,
            ExtractedString {
                value,
                offset,
                encoding,
                length,
                category,
                is_suspicious,
                section: None,
            },
        );
        while self.stored_bytes > MAX_STORED_BYTES
            && let Some((_, dropped)) = self.stored.pop_first()
        {
            self.stored_bytes -= dropped.value.len() + STORED_STRING_OVERHEAD;
        }
    }

    fn finish(self, sections: Option<&[SectionInfo]>) -> StringResult {
        let mut strings: Vec<ExtractedString> = self.stored.into_values().collect();
        strings.sort_unstable_by_key(|s| s.offset);
        for string in &mut strings {
            string.section = sections.and_then(|secs| find_section(secs, string.offset));
        }
        StringResult {
            strings,
            statistics: self.statistics,
            scored_phrases: self.scored_phrases,
        }
    }
}

fn extract_strings(data: &[u8], sections: Option<&[SectionInfo]>) -> StringResult {
    let mut collector = StringCollector::new();
    extract_ascii(data, &mut collector);
    extract_utf16le(data, &mut collector);
    collector.finish(sections)
}

fn is_printable(b: u8) -> bool {
    (PRINTABLE_MIN..=PRINTABLE_MAX).contains(&b) || b == TAB || b == NEWLINE || b == CARRIAGE_RETURN
}

fn extract_ascii(data: &[u8], out: &mut StringCollector) {
    let mut start = 0;
    for run in data.chunk_by(|&a, &b| is_printable(a) == is_printable(b)) {
        if run.len() >= MIN_STRING_LENGTH
            && is_printable(run[0])
            && let Ok(text) = std::str::from_utf8(run)
        {
            out.add(text, start, StringEncoding::Ascii);
        }
        start += run.len() as u64;
    }
}

fn extract_utf16le(data: &[u8], out: &mut StringCollector) {
    let mut start = 0;
    while start < data.len() {
        let length = data[start..]
            .chunks_exact(2)
            .take_while(|unit| unit[1] == 0 && is_printable(unit[0]))
            .count();
        let end = start + 2 * length;
        if length >= MIN_STRING_LENGTH {
            let text: String = data[start..end]
                .iter()
                .step_by(2)
                .map(|&byte| char::from(byte))
                .collect();
            out.add(&text, start as u64, StringEncoding::Utf16Le);
        }
        start = end.max(start + 1);
    }
}

fn find_section(sections: &[SectionInfo], file_offset: u64) -> Option<String> {
    sections
        .iter()
        .find(|s| s.contains_offset(file_offset))
        .map(|s| s.name.clone())
}

fn classify(s: &str) -> StringCategory {
    let lower = s.to_ascii_lowercase();
    if is_url(&lower) {
        return StringCategory::Url;
    }
    if is_ip_address(s) {
        return StringCategory::IpAddress;
    }
    if is_registry_key(s) {
        return if is_persistence_path(s, &lower) {
            StringCategory::PersistencePath
        } else {
            StringCategory::RegistryKey
        };
    }
    if is_shell_command(&lower) {
        return StringCategory::ShellCommand;
    }
    if is_persistence_path(s, &lower) {
        return StringCategory::PersistencePath;
    }
    if is_anti_analysis(s, &lower) {
        return StringCategory::AntiAnalysis;
    }
    if is_packer_signature(s) {
        return StringCategory::PackerSignature;
    }
    if is_suspicious_api(s) {
        return StringCategory::SuspiciousApi;
    }
    if is_debug_artifact(s) {
        return StringCategory::DebugArtifact;
    }
    if is_file_path(s) {
        return StringCategory::FilePath;
    }
    if is_crypto_wallet(s) {
        return StringCategory::CryptoWallet;
    }
    if is_email(s) {
        return StringCategory::Email;
    }
    if is_encoded_data(s) {
        return StringCategory::EncodedData;
    }
    StringCategory::Generic
}

fn is_category_suspicious(category: &StringCategory) -> bool {
    SUSPICIOUS_CATEGORIES.contains(category)
}

fn is_url(lower: &str) -> bool {
    URL_PREFIXES.iter().any(|prefix| lower.starts_with(prefix))
}

fn is_ip_address(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != IP_OCTET_COUNT {
        return false;
    }
    parts.iter().all(|part| {
        if part.is_empty() || part.len() > 3 {
            return false;
        }
        match part.parse::<u32>() {
            Ok(val) => val <= IP_OCTET_MAX,
            Err(_) => false,
        }
    })
}

fn is_file_path(s: &str) -> bool {
    if s.len() >= 3
        && s.as_bytes()[0].is_ascii_uppercase()
        && s.as_bytes()[1] == b':'
        && s.as_bytes()[2] == b'\\'
    {
        return true;
    }
    if s.starts_with("\\\\") {
        return true;
    }
    UNIX_PATH_PREFIXES
        .iter()
        .any(|prefix| s.starts_with(prefix))
}

fn is_registry_key(s: &str) -> bool {
    REGISTRY_PREFIXES.iter().any(|prefix| s.starts_with(prefix))
}

fn is_shell_command(lower: &str) -> bool {
    SHELL_INDICATORS
        .iter()
        .any(|indicator| lower.contains(indicator))
}

fn is_crypto_wallet(s: &str) -> bool {
    if s.len() >= BTC_MIN_LENGTH
        && s.len() <= BTC_MAX_LENGTH
        && (s.starts_with('1') || s.starts_with('3'))
        && s.chars().all(|c| c.is_ascii_alphanumeric())
        && !s
            .chars()
            .any(|c| c == '0' || c == 'O' || c == 'I' || c == 'l')
    {
        return true;
    }

    if s.len() == ETH_ADDRESS_LENGTH
        && s.starts_with(ETH_PREFIX)
        && s[2..].len() == ETH_HEX_DIGITS
        && s[2..].chars().all(|c| c.is_ascii_hexdigit())
    {
        return true;
    }

    false
}

fn is_email(s: &str) -> bool {
    let at_pos = match s.find('@') {
        Some(p) if p > 0 => p,
        _ => return false,
    };
    let domain = &s[at_pos + 1..];
    let dot_pos = match domain.rfind('.') {
        Some(p) if p > 0 => p,
        _ => return false,
    };
    let tld = &domain[dot_pos + 1..];
    if tld.len() < 2 {
        return false;
    }
    let local = &s[..at_pos];
    local.chars().all(|c| {
        c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '%' || c == '+' || c == '-'
    }) && domain[..dot_pos]
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        && tld.chars().all(|c| c.is_ascii_alphabetic())
}

fn is_suspicious_api(s: &str) -> bool {
    SUSPICIOUS_APIS.iter().any(|api| matches_api(s, api.name))
}

fn is_packer_signature(s: &str) -> bool {
    PACKER_SIGNATURES.iter().any(|sig| s.contains(sig))
}

fn is_debug_artifact(s: &str) -> bool {
    DEBUG_ARTIFACTS.iter().any(|artifact| s.contains(artifact))
}

fn is_anti_analysis(s: &str, lower: &str) -> bool {
    s.contains(VBOX_FIRMWARE)
        || ANTI_ANALYSIS_INDICATORS
            .iter()
            .copied()
            .flatten()
            .any(|indicator| lower.contains(indicator))
}

fn is_persistence_path(s: &str, lower: &str) -> bool {
    lower.contains(AUTOSTART_REGISTRY_KEY) || PERSISTENCE_PATHS.iter().any(|path| s.contains(path))
}

fn is_encoded_data(s: &str) -> bool {
    if s.len() < BASE64_MIN_LENGTH || !s.len().is_multiple_of(BASE64_BLOCK) {
        return false;
    }
    let trimmed = s.trim_end_matches('=');
    let padding = s.len() - trimmed.len();
    let has = |class: fn(&u8) -> bool| trimmed.as_bytes().iter().any(class);
    padding <= BASE64_MAX_PADDING
        && trimmed.bytes().all(|b| BASE64_CHARS.contains(&b))
        && has(u8::is_ascii_uppercase)
        && has(u8::is_ascii_lowercase)
        && (padding > 0 || has(|b| !b.is_ascii_alphabetic()))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::context::BinarySource;

    fn load_fixture(name: &str) -> Vec<u8> {
        let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"),);
        std::fs::read(&path).unwrap_or_else(|e| panic!("fixture {path}: {e}"))
    }

    fn make_ctx(data: Vec<u8>) -> AnalysisContext {
        let size = data.len() as u64;
        AnalysisContext::new(
            BinarySource::Buffered(Arc::from(data)),
            "deadbeef".into(),
            "test.bin".into(),
            size,
        )
    }

    #[test]
    fn ascii_extraction_min_length() {
        let data = b"abc\x00abcdef\x00ab\x00longstring\x00";
        let result = extract_strings(data, None);

        let values: Vec<&str> = result.strings.iter().map(|s| s.value.as_str()).collect();
        assert!(!values.contains(&"abc"), "3-char string should be excluded");
        assert!(!values.contains(&"ab"), "2-char string should be excluded");
        assert!(
            values.contains(&"abcdef"),
            "6-char string should be included"
        );
        assert!(
            values.contains(&"longstring"),
            "10-char string should be included"
        );
    }

    #[test]
    fn utf16le_extraction() {
        let s = "Hello World!";
        let mut data: Vec<u8> = Vec::new();
        for c in s.encode_utf16() {
            data.extend_from_slice(&c.to_le_bytes());
        }
        data.push(0x00);
        data.push(0x00);

        let result = extract_strings(&data, None);
        let utf16_strings: Vec<&ExtractedString> = result
            .strings
            .iter()
            .filter(|s| s.encoding == StringEncoding::Utf16Le)
            .collect();
        assert!(!utf16_strings.is_empty(), "should extract UTF-16LE string");
        assert!(utf16_strings.iter().any(|s| s.value.contains("Hello")));
    }

    fn utf16le(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn utf16le_is_found_at_even_and_odd_offsets() {
        for padding in 2..4 {
            let mut data = vec![0u8; padding];
            data.extend(utf16le("powershell -enc AAAA"));
            data.extend([0, 0, 0]);
            data.extend(utf16le("second"));
            data.extend([0, 0]);
            let found: Vec<(u64, String)> = extract_strings(&data, None)
                .strings
                .into_iter()
                .map(|s| (s.offset, s.value))
                .collect();

            assert_eq!(
                found,
                [
                    (padding as u64, "powershell -enc AAAA".to_string()),
                    (padding as u64 + 43, "second".to_string()),
                ]
            );
        }
    }

    #[test]
    fn full_store_keeps_evidence_and_the_longest_strings() {
        const FILLER: usize = 100_000;
        let long = "a much longer sentence than the filler around it";
        let mut data = Vec::new();
        for i in 0..FILLER {
            data.extend(format!("f{i:05}\0").into_bytes());
        }
        for text in [long, "cmd.exe", "http://c2.example.ru/", "Hyper-V"] {
            data.extend(text.as_bytes());
            data.push(0);
        }
        let result = extract_strings(&data, None);
        let stored: Vec<&str> = result.strings.iter().map(|s| s.value.as_str()).collect();

        assert_eq!(result.statistics.total, FILLER + 4);
        assert!(stored.len() < FILLER);
        for text in [long, "cmd.exe", "http://c2.example.ru/", "Hyper-V"] {
            assert!(stored.contains(&text), "{text}");
        }
    }

    #[test]
    fn long_string_is_stored_in_part_and_searched_in_full() {
        let mut data = vec![b'x'; 10_000];
        data.extend(b" Hyper-V");
        let result = extract_strings(&data, None);

        assert_eq!(result.strings[0].length, 10_008);
        assert_eq!(result.strings[0].value.len(), MAX_STORED_LENGTH);
        assert!(result.mentions_any(&["hyper-v"]));
        assert!(!result.mentions_any(&["vmware"]));
    }

    #[test]
    fn category_url() {
        assert_eq!(classify("https://evil.com/payload"), StringCategory::Url,);
        assert_eq!(classify("http://malware.ru/dropper"), StringCategory::Url,);
        assert_eq!(classify("ftp://files.example.com"), StringCategory::Url,);
    }

    #[test]
    fn category_ip_address() {
        assert_eq!(classify("192.168.1.1"), StringCategory::IpAddress,);
        assert_eq!(classify("10.0.0.1"), StringCategory::IpAddress,);
        assert_ne!(classify("999.999.999.999"), StringCategory::IpAddress,);
        assert_ne!(classify("1.2.3"), StringCategory::IpAddress,);
    }

    #[test]
    fn category_registry_key() {
        assert_eq!(
            classify("HKLM\\Software\\Microsoft"),
            StringCategory::RegistryKey,
        );
        assert_eq!(classify("HKEY_LOCAL_MACHINE"), StringCategory::RegistryKey,);
    }

    #[test]
    fn category_file_path() {
        assert_eq!(
            classify("C:\\Windows\\System32\\notepad.exe"),
            StringCategory::FilePath,
        );
        assert_eq!(classify("/tmp/output.log"), StringCategory::FilePath,);
        assert_eq!(classify("\\\\server\\share"), StringCategory::FilePath,);
    }

    #[test]
    fn category_shell_command() {
        assert_eq!(classify("cmd.exe /c whoami"), StringCategory::ShellCommand,);
        assert_eq!(
            classify("/bin/bash -c echo hi"),
            StringCategory::ShellCommand,
        );
    }

    #[test]
    fn category_packer_signature() {
        assert_eq!(classify("UPX!"), StringCategory::PackerSignature,);
        assert_eq!(
            classify("This is .themida packed"),
            StringCategory::PackerSignature,
        );
        for name in [".MPRESS1", ".vmp0", ".enigma2", ".aspack", "PECompact2"] {
            assert_eq!(classify(name), StringCategory::PackerSignature, "{name}");
        }
    }

    #[test]
    fn category_packer_signature_excludes_ordinary_words() {
        for text in [
            "COMPRESSED",
            "decompress(DECOMPRESS_FAST)",
            "UNSPEC28",
            "MHASPacketLabel",
            "llvm.hexagon.M2.vmpy2es.s0",
        ] {
            assert_ne!(classify(text), StringCategory::PackerSignature, "{text}");
        }
    }

    #[test]
    fn category_anti_analysis() {
        assert_eq!(
            classify("VMware Virtual Platform"),
            StringCategory::AntiAnalysis,
        );
        assert_eq!(classify("wireshark.exe"), StringCategory::AntiAnalysis,);
        for name in [
            "VBoxService.exe",
            "VBoxVBoxVBox",
            "\\\\.\\VBoxMiniRdrDN",
            "VBOX",
            "XenVMMXenVMM",
            "Microsoft Hyper-V",
            "cuckoomon.dll",
        ] {
            assert_eq!(classify(name), StringCategory::AntiAnalysis, "{name}");
        }
    }

    #[test]
    fn category_anti_analysis_excludes_layouts_and_chance_matches() {
        for text in [
            "QVBoxLayout",
            "gtk_vbox_new",
            "dialog-vbox1",
            "checkStaleIndexEntries",
        ] {
            assert_eq!(classify(text), StringCategory::Generic, "{text}");
        }
    }

    #[test]
    fn category_persistence() {
        assert_eq!(
            classify(
                "Software\\Microsoft\\Windows\\\
                 CurrentVersion\\Run"
            ),
            StringCategory::PersistencePath,
        );
        assert_eq!(classify("/etc/crontab"), StringCategory::PersistencePath,);
    }

    #[test]
    fn category_persistence_with_registry_hive() {
        for key in [
            "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
            "hklm\\software\\microsoft\\windows\\currentversion\\run",
        ] {
            assert_eq!(classify(key), StringCategory::PersistencePath, "{key}");
        }
        assert_eq!(
            classify("HKLM\\SOFTWARE\\Microsoft\\PowerShell\\1\\ShellIds"),
            StringCategory::RegistryKey,
        );
        assert_eq!(classify("System.Web.Profile"), StringCategory::Generic);
    }

    #[test]
    fn category_suspicious_api_with_suffix() {
        for name in [
            "VirtualAllocEx",
            "URLDownloadToFileA",
            "CreateServiceW",
            "_ptrace",
        ] {
            assert_eq!(classify(name), StringCategory::SuspiciousApi, "{name}");
        }
        assert_eq!(classify("CreateServiceX"), StringCategory::Generic);
    }

    #[test]
    fn category_encoded_data() {
        assert_eq!(
            classify("SGVsbG8gV29ybGQhIFRoaXMgaXM="),
            StringCategory::EncodedData,
        );
        assert_eq!(
            classify("TVqQAAMAAAAEAAAA//8AALgAAAAAAAAA"),
            StringCategory::EncodedData,
        );
        assert_ne!(classify("short"), StringCategory::EncodedData,);
    }

    #[test]
    fn category_encoded_data_excludes_identifiers() {
        for name in [
            "SetUnhandledExceptionFilter",
            "GetSystemTimeAsFileTime",
            "InitializeCriticalSectionAndSpinCount",
            "HandleCanceledOperations",
            "da39a3ee5e6b4b0d3255bfef95601890afd80709",
            "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709",
            "getUserPreferences2ForKey",
        ] {
            assert_ne!(classify(name), StringCategory::EncodedData, "{name}");
        }
    }

    #[test]
    fn category_email() {
        assert_eq!(classify("user@example.com"), StringCategory::Email,);
    }

    #[test]
    fn suspicious_flag_by_category() {
        assert!(is_category_suspicious(&StringCategory::ShellCommand));
        assert!(is_category_suspicious(&StringCategory::AntiAnalysis));
        assert!(is_category_suspicious(&StringCategory::PackerSignature));
        assert!(is_category_suspicious(&StringCategory::PersistencePath));
        assert!(is_category_suspicious(&StringCategory::EncodedData));
        assert!(is_category_suspicious(&StringCategory::CryptoWallet));
        assert!(is_category_suspicious(&StringCategory::SuspiciousApi));
        assert!(!is_category_suspicious(&StringCategory::Generic));
        assert!(!is_category_suspicious(&StringCategory::Url));
    }

    #[test]
    fn elf_strings_extracted() {
        let data = load_fixture("hello_elf");
        let result = extract_strings(&data, None);

        assert!(
            !result.strings.is_empty(),
            "ELF binary should contain strings"
        );
        assert!(result.statistics.total > 0);
    }

    #[test]
    fn string_pass_populates_context() {
        let data = load_fixture("hello_elf");
        let mut ctx = make_ctx(data);
        assert!(ctx.string_result.is_none());

        StringPass.run(&mut ctx).unwrap();
        assert!(ctx.string_result.is_some());
    }

    #[test]
    fn section_attribution() {
        let sections = vec![SectionInfo {
            name: ".rodata".into(),
            virtual_address: 0,
            virtual_size: 100,
            raw_offset: 10,
            raw_size: 100,
            permissions: crate::types::SectionPermissions {
                read: true,
                write: false,
                execute: false,
            },
            sha256: String::new(),
        }];

        let found = find_section(&sections, 50);
        assert_eq!(found, Some(".rodata".into()));

        let not_found = find_section(&sections, 200);
        assert_eq!(not_found, None);
    }
}
