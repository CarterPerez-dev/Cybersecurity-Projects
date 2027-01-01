// ©AngelaMos | 2026
// imports.rs
//
// Import/export table analysis pass
//
// ImportPass depends on format and extracts import tables,
// export tables, and linked library lists from ELF, PE,
// and Mach-O binaries via goblin. TECHNIQUES holds the name
// and tactics of every MITRE ATT&CK technique in use, worded
// as in ATT&CK v20.1. SUSPICIOUS_APIS defines 22 APIs tagged
// with the IDs of those techniques, covering
// injection (T1055), process hollowing (T1055.012), APC
// injection (T1055.004), anti-debug (T1622), token
// manipulation (T1134), persistence (T1547.001,
// T1543.003), download (T1105), network (T1071),
// deobfuscation (T1140), and Linux-specific APIs (ptrace,
// mprotect, dlopen, dlsym, execve, process_vm_readv/
// writev). SUSPICIOUS_COMBINATIONS defines 17 multi-API
// chain detections under 15 names, including Process
// Injection Chain, Process Hollowing, Credential Theft,
// APC/DLL Injection, Download and Execute, Registry/Service
// Persistence, and Linux-specific chains (ptrace injection,
// RWX memory, C2 connection, reverse shell, network
// listener, dynamic loading, process injection). matches_api
// accepts the Windows A/W suffix and the underscore that
// Mach-O puts in front of every C symbol. extract_elf,
// extract_pe, and extract_mach dispatch to format-specific
// importers that populate ImportEntry with library,
// function, address, ordinal, and threat tags. Every import
// is kept because the score depends on it; of the exports,
// at most MAX_STORED_EXPORTS are listed and all are counted.
// detect_combinations matches import function names against
// CombinationDef patterns with deduplication.
// collect_mitre_mappings emits per-API MITRE technique
// mappings. Unit tests verify ELF import extraction,
// suspicious API flagging, combination detection for
// injection chains, reverse shells, and A/W suffixes, false
// positive rejection, MITRE mapping collection, and context
// population.
//
// Connects to:
//   address.rs        - JSON form of every address
//   pass.rs           - AnalysisPass trait, Sealed
//   context.rs        - AnalysisContext
//   formats/mod.rs    - with_object, stored_text
//   formats/macho.rs  - open_image
//   formats/dyld.rs   - Mach-O imports and exports
//   passes/strings.rs - matches_api on string constants
//   types.rs          - Severity
//   error.rs          - EngineError

use std::collections::HashSet;

use goblin::Object;
use goblin::mach::Mach;
use serde::{Deserialize, Serialize};

use crate::address;
use crate::context::AnalysisContext;
use crate::error::EngineError;
use crate::formats::{dyld, macho, stored_text, with_object};
use crate::pass::{AnalysisPass, Sealed};
use crate::types::Severity;

const MACHO_SYMBOL_PREFIX: char = '_';
const MAX_STORED_EXPORTS: usize = 20_000;

type ImportsExportsLibs = (Vec<ImportEntry>, Vec<ExportEntry>, Vec<String>);

pub(crate) struct Technique {
    pub id: &'static str,
    pub name: &'static str,
    pub tactics: &'static str,
}

const TECHNIQUES: &[Technique] = &[
    Technique {
        id: "T1003",
        name: "OS Credential Dumping",
        tactics: "Credential Access",
    },
    Technique {
        id: "T1055",
        name: "Process Injection",
        tactics: "Stealth, Privilege Escalation",
    },
    Technique {
        id: "T1055.001",
        name: "Dynamic-link Library Injection",
        tactics: "Stealth, Privilege Escalation",
    },
    Technique {
        id: "T1055.004",
        name: "Asynchronous Procedure Call",
        tactics: "Stealth, Privilege Escalation",
    },
    Technique {
        id: "T1055.008",
        name: "Ptrace System Calls",
        tactics: "Stealth, Privilege Escalation",
    },
    Technique {
        id: "T1055.012",
        name: "Process Hollowing",
        tactics: "Stealth, Privilege Escalation",
    },
    Technique {
        id: "T1059",
        name: "Command and Scripting Interpreter",
        tactics: "Execution",
    },
    Technique {
        id: "T1059.004",
        name: "Unix Shell",
        tactics: "Execution",
    },
    Technique {
        id: "T1071",
        name: "Application Layer Protocol",
        tactics: "Command and Control",
    },
    Technique {
        id: "T1105",
        name: "Ingress Tool Transfer",
        tactics: "Command and Control",
    },
    Technique {
        id: "T1129",
        name: "Shared Modules",
        tactics: "Execution",
    },
    Technique {
        id: "T1134",
        name: "Access Token Manipulation",
        tactics: "Stealth, Privilege Escalation",
    },
    Technique {
        id: "T1140",
        name: "Deobfuscate/Decode Files or Information",
        tactics: "Stealth",
    },
    Technique {
        id: "T1543.003",
        name: "Windows Service",
        tactics: "Persistence, Privilege Escalation",
    },
    Technique {
        id: "T1547.001",
        name: "Registry Run Keys / Startup Folder",
        tactics: "Persistence, Privilege Escalation",
    },
    Technique {
        id: "T1622",
        name: "Debugger Evasion",
        tactics: "Stealth, Discovery",
    },
];

pub(crate) fn technique(id: &str) -> Option<&'static Technique> {
    TECHNIQUES.iter().find(|technique| technique.id == id)
}

pub struct SuspiciousApiDef {
    pub name: &'static str,
    pub tag: &'static str,
    pub mitre_id: &'static str,
}

pub const SUSPICIOUS_APIS: &[SuspiciousApiDef] = &[
    SuspiciousApiDef {
        name: "VirtualAllocEx",
        tag: "injection",
        mitre_id: "T1055",
    },
    SuspiciousApiDef {
        name: "WriteProcessMemory",
        tag: "injection",
        mitre_id: "T1055",
    },
    SuspiciousApiDef {
        name: "CreateRemoteThread",
        tag: "injection",
        mitre_id: "T1055",
    },
    SuspiciousApiDef {
        name: "NtUnmapViewOfSection",
        tag: "hollowing",
        mitre_id: "T1055.012",
    },
    SuspiciousApiDef {
        name: "SetThreadContext",
        tag: "hollowing",
        mitre_id: "T1055.012",
    },
    SuspiciousApiDef {
        name: "QueueUserAPC",
        tag: "apc-injection",
        mitre_id: "T1055.004",
    },
    SuspiciousApiDef {
        name: "IsDebuggerPresent",
        tag: "anti-debug",
        mitre_id: "T1622",
    },
    SuspiciousApiDef {
        name: "NtQueryInformationProcess",
        tag: "anti-debug",
        mitre_id: "T1622",
    },
    SuspiciousApiDef {
        name: "OpenProcessToken",
        tag: "token-manipulation",
        mitre_id: "T1134",
    },
    SuspiciousApiDef {
        name: "AdjustTokenPrivileges",
        tag: "token-manipulation",
        mitre_id: "T1134",
    },
    SuspiciousApiDef {
        name: "RegSetValueEx",
        tag: "persistence",
        mitre_id: "T1547.001",
    },
    SuspiciousApiDef {
        name: "CreateService",
        tag: "persistence",
        mitre_id: "T1543.003",
    },
    SuspiciousApiDef {
        name: "URLDownloadToFile",
        tag: "download",
        mitre_id: "T1105",
    },
    SuspiciousApiDef {
        name: "InternetOpen",
        tag: "network",
        mitre_id: "T1071",
    },
    SuspiciousApiDef {
        name: "CryptDecrypt",
        tag: "deobfuscation",
        mitre_id: "T1140",
    },
    SuspiciousApiDef {
        name: "ptrace",
        tag: "injection",
        mitre_id: "T1055.008",
    },
    SuspiciousApiDef {
        name: "mprotect",
        tag: "memory-manipulation",
        mitre_id: "",
    },
    SuspiciousApiDef {
        name: "dlopen",
        tag: "loading",
        mitre_id: "T1129",
    },
    SuspiciousApiDef {
        name: "dlsym",
        tag: "loading",
        mitre_id: "T1129",
    },
    SuspiciousApiDef {
        name: "execve",
        tag: "execution",
        mitre_id: "T1059",
    },
    SuspiciousApiDef {
        name: "process_vm_readv",
        tag: "injection",
        mitre_id: "T1055",
    },
    SuspiciousApiDef {
        name: "process_vm_writev",
        tag: "injection",
        mitre_id: "T1055",
    },
];

struct CombinationDef {
    name: &'static str,
    description: &'static str,
    patterns: &'static [&'static str],
    mitre_id: &'static str,
    severity: Severity,
}

const SUSPICIOUS_COMBINATIONS: &[CombinationDef] = &[
    CombinationDef {
        name: "Process Injection Chain",
        description: "VirtualAllocEx + WriteProcessMemory \
                      + CreateRemoteThread",
        patterns: &["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"],
        mitre_id: "T1055",
        severity: Severity::Critical,
    },
    CombinationDef {
        name: "Process Hollowing",
        description: "CreateProcess + \
                      NtUnmapViewOfSection + \
                      SetThreadContext + ResumeThread",
        patterns: &[
            "CreateProcess*",
            "NtUnmapViewOfSection",
            "SetThreadContext",
            "ResumeThread",
        ],
        mitre_id: "T1055.012",
        severity: Severity::Critical,
    },
    CombinationDef {
        name: "APC Injection",
        description: "QueueUserAPC + OpenThread",
        patterns: &["QueueUserAPC", "OpenThread"],
        mitre_id: "T1055.004",
        severity: Severity::High,
    },
    CombinationDef {
        name: "DLL Injection",
        description: "LoadLibrary + CreateRemoteThread",
        patterns: &["LoadLibrary*", "CreateRemoteThread"],
        mitre_id: "T1055.001",
        severity: Severity::High,
    },
    CombinationDef {
        name: "Credential Theft",
        description: "OpenProcess + ReadProcessMemory",
        patterns: &["OpenProcess", "ReadProcessMemory"],
        mitre_id: "T1003",
        severity: Severity::Critical,
    },
    CombinationDef {
        name: "Service Persistence",
        description: "OpenSCManager + CreateService",
        patterns: &["OpenSCManager*", "CreateService*"],
        mitre_id: "T1543.003",
        severity: Severity::Medium,
    },
    CombinationDef {
        name: "Registry Persistence",
        description: "RegOpenKeyEx + RegSetValueEx",
        patterns: &["RegOpenKeyEx*", "RegSetValueEx*"],
        mitre_id: "T1547.001",
        severity: Severity::Medium,
    },
    CombinationDef {
        name: "Download and Execute",
        description: "URLDownloadToFile + ShellExecute",
        patterns: &["URLDownloadToFile*", "ShellExecute*"],
        mitre_id: "T1105",
        severity: Severity::High,
    },
    CombinationDef {
        name: "Download and Execute",
        description: "URLDownloadToFile + WinExec",
        patterns: &["URLDownloadToFile*", "WinExec"],
        mitre_id: "T1105",
        severity: Severity::High,
    },
    CombinationDef {
        name: "Linux ptrace Injection",
        description: "ptrace-based process injection",
        patterns: &["ptrace"],
        mitre_id: "T1055.008",
        severity: Severity::High,
    },
    CombinationDef {
        name: "Linux RWX Memory",
        description: "mmap + mprotect for RWX memory",
        patterns: &["mmap", "mprotect"],
        mitre_id: "",
        severity: Severity::Medium,
    },
    CombinationDef {
        name: "Linux C2 Connection",
        description: "socket + connect + inet_pton \
                      hardcoded C2 address",
        patterns: &["socket", "connect", "inet_pton"],
        mitre_id: "T1071",
        severity: Severity::High,
    },
    CombinationDef {
        name: "Linux C2 Connection",
        description: "socket + connect + inet_addr \
                      hardcoded C2 address",
        patterns: &["socket", "connect", "inet_addr"],
        mitre_id: "T1071",
        severity: Severity::High,
    },
    CombinationDef {
        name: "Linux Reverse Shell",
        description: "connect + dup2 + exec \
                      shell wired to a socket",
        patterns: &["connect", "dup2", "exec*"],
        mitre_id: "T1059.004",
        severity: Severity::High,
    },
    CombinationDef {
        name: "Linux Network Listener",
        description: "socket + bind + listen + accept \
                      backdoor listener",
        patterns: &["socket", "bind", "listen", "accept"],
        mitre_id: "",
        severity: Severity::High,
    },
    CombinationDef {
        name: "Linux Dynamic Loading",
        description: "dlopen + dlsym runtime \
                      API resolution",
        patterns: &["dlopen", "dlsym"],
        mitre_id: "T1129",
        severity: Severity::Medium,
    },
    CombinationDef {
        name: "Linux Process Injection",
        description: "process_vm_writev \
                      cross-process memory write",
        patterns: &["process_vm_writev"],
        mitre_id: "T1055",
        severity: Severity::Critical,
    },
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportResult {
    pub imports: Vec<ImportEntry>,
    pub exports: Vec<ExportEntry>,
    pub libraries: Vec<String>,
    pub suspicious_combinations: Vec<SuspiciousCombination>,
    pub mitre_mappings: Vec<MitreMapping>,
    pub statistics: ImportStatistics,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportEntry {
    pub library: String,
    pub function: String,
    #[serde(with = "address::optional")]
    pub address: Option<u64>,
    pub ordinal: Option<u16>,
    pub is_suspicious: bool,
    pub threat_tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportEntry {
    pub name: Option<String>,
    #[serde(with = "address")]
    pub address: u64,
    pub ordinal: Option<u16>,
    pub is_forwarded: bool,
    pub forward_target: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuspiciousCombination {
    pub name: String,
    pub description: String,
    pub apis: Vec<String>,
    pub mitre_id: String,
    pub severity: Severity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MitreMapping {
    pub technique_id: String,
    pub api: String,
    pub tag: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportStatistics {
    pub total_imports: usize,
    pub total_exports: usize,
    pub suspicious_count: usize,
    pub library_count: usize,
}

pub struct ImportPass;

impl Sealed for ImportPass {}

impl AnalysisPass for ImportPass {
    fn name(&self) -> &'static str {
        "imports"
    }

    fn dependencies(&self) -> &[&'static str] {
        &["format"]
    }

    fn run(&self, ctx: &mut AnalysisContext) -> Result<(), EngineError> {
        let result = analyze_imports(ctx.data())?;
        ctx.import_result = Some(result);
        Ok(())
    }
}

fn analyze_imports(data: &[u8]) -> Result<ImportResult, EngineError> {
    let (imports, mut exports, libraries) = with_object(data, |object, image, _| match object {
        Object::Elf(elf) => Ok(extract_elf(&elf)),
        Object::PE(pe) => Ok(extract_pe(&pe)),
        Object::Mach(mach) => extract_mach(mach, image),
        _ => Ok((Vec::new(), Vec::new(), Vec::new())),
    })?;

    let suspicious_combinations = detect_combinations(&imports);
    let mitre_mappings = collect_mitre_mappings(&imports);
    let suspicious_count = imports.iter().filter(|i| i.is_suspicious).count();

    let statistics = ImportStatistics {
        total_imports: imports.len(),
        total_exports: exports.len(),
        suspicious_count,
        library_count: libraries.len(),
    };
    exports.truncate(MAX_STORED_EXPORTS);

    Ok(ImportResult {
        imports,
        exports,
        libraries,
        suspicious_combinations,
        mitre_mappings,
        statistics,
    })
}

fn extract_elf(elf: &goblin::elf::Elf) -> ImportsExportsLibs {
    let libraries: Vec<String> = elf.libraries.iter().map(|s| stored_text(s)).collect();

    let mut imports = Vec::new();
    for sym in elf.dynsyms.iter() {
        if !sym.is_import() || sym.st_name == 0 {
            continue;
        }
        let name = elf.dynstrtab.get_at(sym.st_name).unwrap_or("");
        if name.is_empty() {
            continue;
        }
        let (is_suspicious, threat_tags) = flag_suspicious(name);
        imports.push(ImportEntry {
            library: String::new(),
            function: stored_text(name),
            address: None,
            ordinal: None,
            is_suspicious,
            threat_tags,
        });
    }

    let mut exports = Vec::new();
    for sym in elf.dynsyms.iter() {
        if sym.is_import() || sym.st_value == 0 || sym.st_name == 0 {
            continue;
        }
        let name = elf.dynstrtab.get_at(sym.st_name).unwrap_or("");
        if name.is_empty() {
            continue;
        }
        exports.push(ExportEntry {
            name: Some(stored_text(name)),
            address: sym.st_value,
            ordinal: None,
            is_forwarded: false,
            forward_target: None,
        });
    }

    (imports, exports, libraries)
}

fn extract_pe(pe: &goblin::pe::PE) -> ImportsExportsLibs {
    let mut lib_set = HashSet::new();
    let mut imports = Vec::new();

    for import in &pe.imports {
        let dll = stored_text(import.dll);
        lib_set.insert(dll.clone());
        let (is_suspicious, threat_tags) = flag_suspicious(&import.name);
        imports.push(ImportEntry {
            library: dll,
            function: stored_text(&import.name),
            address: Some(import.rva as u64),
            ordinal: Some(import.ordinal),
            is_suspicious,
            threat_tags,
        });
    }

    let mut exports = Vec::new();
    for export in &pe.exports {
        let is_forwarded = export.reexport.is_some();
        let forward_target = export.reexport.as_ref().map(|r| match r {
            goblin::pe::export::Reexport::DLLName { export: name, lib } => {
                format!("{}!{}", stored_text(lib), stored_text(name))
            }
            goblin::pe::export::Reexport::DLLOrdinal { ordinal, lib } => {
                format!("{}!#{ordinal}", stored_text(lib))
            }
        });
        exports.push(ExportEntry {
            name: export.name.map(stored_text),
            address: export.rva as u64,
            ordinal: None,
            is_forwarded,
            forward_target,
        });
    }

    let libraries: Vec<String> = lib_set.into_iter().collect();
    (imports, exports, libraries)
}

fn extract_mach(mach: Mach, data: &[u8]) -> Result<ImportsExportsLibs, EngineError> {
    let image = macho::open_image(mach, data)?;

    let imports = dyld::imports(&image.macho, image.bytes)
        .into_iter()
        .map(|import| {
            let (is_suspicious, threat_tags) = flag_suspicious(&import.name);
            ImportEntry {
                library: import.library,
                function: import.name,
                address: import.address,
                ordinal: None,
                is_suspicious,
                threat_tags,
            }
        })
        .collect();

    let exports = dyld::exports(&image.macho, image.bytes)
        .into_iter()
        .map(|export| ExportEntry {
            name: Some(export.name),
            address: export.address,
            ordinal: None,
            is_forwarded: export.forward_target.is_some(),
            forward_target: export.forward_target,
        })
        .collect();

    let libraries = image
        .macho
        .libs
        .iter()
        .filter(|lib| !lib.is_empty())
        .map(|lib| stored_text(lib))
        .collect();

    Ok((imports, exports, libraries))
}

fn flag_suspicious(name: &str) -> (bool, Vec<String>) {
    let mut tags = Vec::new();
    for api in SUSPICIOUS_APIS {
        if matches_api(name, api.name) {
            tags.push(api.tag.to_string());
        }
    }
    let is_suspicious = !tags.is_empty();
    (is_suspicious, tags)
}

fn c_name(symbol: &str) -> &str {
    symbol.strip_prefix(MACHO_SYMBOL_PREFIX).unwrap_or(symbol)
}

pub(crate) fn matches_api(symbol: &str, api_name: &str) -> bool {
    c_name(symbol)
        .strip_prefix(api_name)
        .is_some_and(|suffix| matches!(suffix, "" | "A" | "W"))
}

fn matches_pattern(symbol: &str, pattern: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix('*') {
        c_name(symbol).starts_with(prefix)
    } else {
        matches_api(symbol, pattern)
    }
}

fn detect_combinations(imports: &[ImportEntry]) -> Vec<SuspiciousCombination> {
    let function_names: Vec<&str> = imports.iter().map(|i| i.function.as_str()).collect();
    let mut results = Vec::new();
    let mut seen = HashSet::new();

    for combo in SUSPICIOUS_COMBINATIONS {
        if seen.contains(combo.name) {
            continue;
        }
        let all_matched = combo.patterns.iter().all(|pattern| {
            function_names
                .iter()
                .any(|name| matches_pattern(name, pattern))
        });
        if !all_matched {
            continue;
        }

        let matched_apis: Vec<String> = combo
            .patterns
            .iter()
            .filter_map(|pattern| {
                function_names
                    .iter()
                    .find(|name| matches_pattern(name, pattern))
                    .map(|name| name.to_string())
            })
            .collect();

        results.push(SuspiciousCombination {
            name: combo.name.into(),
            description: combo.description.into(),
            apis: matched_apis,
            mitre_id: combo.mitre_id.into(),
            severity: combo.severity.clone(),
        });
        seen.insert(combo.name);
    }

    results
}

fn collect_mitre_mappings(imports: &[ImportEntry]) -> Vec<MitreMapping> {
    let mut mappings = Vec::new();
    for import in imports {
        if !import.is_suspicious {
            continue;
        }
        for api in SUSPICIOUS_APIS {
            if matches_api(&import.function, api.name) && !api.mitre_id.is_empty() {
                mappings.push(MitreMapping {
                    technique_id: api.mitre_id.into(),
                    api: import.function.clone(),
                    tag: api.tag.into(),
                });
            }
        }
    }
    mappings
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
    fn elf_imports_extracted() {
        let data = load_fixture("hello_elf");
        let result = analyze_imports(&data).unwrap();

        assert!(!result.imports.is_empty(), "ELF binary should have imports");
        assert!(
            !result.libraries.is_empty(),
            "ELF binary should list needed libraries"
        );
        assert!(result.statistics.total_imports > 0);
    }

    #[test]
    fn suspicious_api_flagging() {
        let (is_suspicious, tags) = flag_suspicious("VirtualAllocEx");
        assert!(is_suspicious);
        assert!(tags.contains(&"injection".to_string()));

        let (is_suspicious, tags) = flag_suspicious("RegSetValueExW");
        assert!(is_suspicious);
        assert!(tags.contains(&"persistence".to_string()));

        let (is_suspicious, _) = flag_suspicious("printf");
        assert!(!is_suspicious);
    }

    #[test]
    fn combination_detection_injection_chain() {
        let imports = vec![
            ImportEntry {
                library: "kernel32.dll".into(),
                function: "VirtualAllocEx".into(),
                address: None,
                ordinal: None,
                is_suspicious: true,
                threat_tags: vec!["injection".into()],
            },
            ImportEntry {
                library: "kernel32.dll".into(),
                function: "WriteProcessMemory".into(),
                address: None,
                ordinal: None,
                is_suspicious: true,
                threat_tags: vec!["injection".into()],
            },
            ImportEntry {
                library: "kernel32.dll".into(),
                function: "CreateRemoteThread".into(),
                address: None,
                ordinal: None,
                is_suspicious: true,
                threat_tags: vec!["injection".into()],
            },
        ];

        let combos = detect_combinations(&imports);
        assert_eq!(combos.len(), 1);
        assert_eq!(combos[0].name, "Process Injection Chain");
        assert_eq!(combos[0].mitre_id, "T1055");
        assert_eq!(combos[0].severity, Severity::Critical);
    }

    #[test]
    fn combination_with_aw_suffix() {
        let imports = vec![
            ImportEntry {
                library: "advapi32.dll".into(),
                function: "RegOpenKeyExA".into(),
                address: None,
                ordinal: None,
                is_suspicious: false,
                threat_tags: vec![],
            },
            ImportEntry {
                library: "advapi32.dll".into(),
                function: "RegSetValueExW".into(),
                address: None,
                ordinal: None,
                is_suspicious: true,
                threat_tags: vec!["persistence".into()],
            },
        ];

        let combos = detect_combinations(&imports);
        assert!(combos.iter().any(|c| c.name == "Registry Persistence"));
    }

    #[test]
    fn no_false_positive_combinations() {
        let imports = vec![ImportEntry {
            library: "kernel32.dll".into(),
            function: "VirtualAllocEx".into(),
            address: None,
            ordinal: None,
            is_suspicious: true,
            threat_tags: vec!["injection".into()],
        }];

        let combos = detect_combinations(&imports);
        assert!(
            !combos.iter().any(|c| c.name == "Process Injection Chain"),
            "should not detect chain with only one API"
        );
    }

    fn detect_in(names: &[&str]) -> Vec<SuspiciousCombination> {
        let imports: Vec<ImportEntry> = names
            .iter()
            .map(|name| ImportEntry {
                library: String::new(),
                function: (*name).into(),
                address: None,
                ordinal: None,
                is_suspicious: false,
                threat_tags: vec![],
            })
            .collect();
        detect_combinations(&imports)
    }

    #[test]
    fn socket_wired_to_a_shell_is_a_reverse_shell() {
        for exec in ["execve", "execl", "execvp"] {
            let combos = detect_in(&["socket", "connect", "dup2", exec]);
            assert_eq!(combos.len(), 1, "{exec}");
            assert_eq!(combos[0].name, "Linux Reverse Shell");
            assert_eq!(combos[0].mitre_id, "T1059.004");
            assert_eq!(combos[0].apis, ["connect", "dup2", exec]);
        }
    }

    #[test]
    fn network_client_that_starts_programs_is_not_a_reverse_shell() {
        assert!(detect_in(&["socket", "connect", "execve"]).is_empty());
    }

    #[test]
    fn hardcoded_address_is_recognized_with_either_parser() {
        for parser in ["inet_pton", "inet_addr"] {
            let combos = detect_in(&["socket", "connect", parser]);
            assert_eq!(combos.len(), 1, "{parser}");
            assert_eq!(combos[0].name, "Linux C2 Connection");
        }
    }

    #[test]
    fn mach_o_underscore_is_ignored_when_matching() {
        assert!(flag_suspicious("_ptrace").0);
        assert!(!flag_suspicious("__ptrace").0);
        assert_eq!(
            detect_in(&["_connect", "_dup2", "_execve"])[0].name,
            "Linux Reverse Shell"
        );
    }

    #[test]
    fn mitre_mappings_collected() {
        let imports = vec![
            ImportEntry {
                library: String::new(),
                function: "ptrace".into(),
                address: None,
                ordinal: None,
                is_suspicious: true,
                threat_tags: vec!["injection".into()],
            },
            ImportEntry {
                library: String::new(),
                function: "printf".into(),
                address: None,
                ordinal: None,
                is_suspicious: false,
                threat_tags: vec![],
            },
        ];

        let mappings = collect_mitre_mappings(&imports);
        assert_eq!(mappings.len(), 1);
        assert_eq!(mappings[0].technique_id, "T1055.008");
        assert_eq!(mappings[0].api, "ptrace");
    }

    #[test]
    fn technique_table_covers_exactly_the_ids_in_use() {
        let api_ids = SUSPICIOUS_APIS.iter().map(|api| api.mitre_id);
        let combination_ids = SUSPICIOUS_COMBINATIONS.iter().map(|c| c.mitre_id);
        let used: HashSet<&str> = api_ids
            .chain(combination_ids)
            .filter(|id| !id.is_empty())
            .collect();
        let named: HashSet<&str> = TECHNIQUES.iter().map(|t| t.id).collect();

        assert_eq!(used, named);
        assert_eq!(named.len(), TECHNIQUES.len());
    }

    #[test]
    fn import_pass_populates_context() {
        let data = load_fixture("hello_elf");
        let mut ctx = make_ctx(data);
        assert!(ctx.import_result.is_none());

        ImportPass.run(&mut ctx).unwrap();
        assert!(ctx.import_result.is_some());
    }
}
