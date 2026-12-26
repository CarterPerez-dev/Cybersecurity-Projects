// ©AngelaMos | 2026
// threat.rs
//
// Weighted threat scoring and risk classification pass
//
// ThreatPass depends on all five preceding passes (format,
// imports, strings, entropy, disasm) and produces a
// composite threat score across eight capped scoring
// categories: Import/API Analysis (max 20), Entropy
// Analysis (max 15), Packing Indicators (max 15), String
// Analysis (max 10), Section Anomalies (max 10), Entry
// Point Anomalies (max 10), Anti-Analysis Indicators
// (max 10), and YARA Signature Matches (max 10). The pass
// holds the YARA scanner, so the rules are compiled once
// when the engine is created and not for every file.
// score_imports weights injection chains (15), hollowing
// chains (15), credential access (12), APC injection (8),
// anti-debug APIs (3 for each, 8 for the native one),
// download/execute (6), persistence (7), very few imports
// (5), and Linux-specific chains (ptrace 8, RWX memory 5, C2
// 10, reverse shell 8, network listener 8, dynamic loading
// 5, process injection 15). score_entropy flags high-entropy
// sections (6 pts, cap 2) and very high overall entropy (3
// pts). score_packing checks packer section names (5 for
// each and 3 for the anomalies they raise), signature
// matches (3), empty raw with virtual (4), high VR ratio
// (3), PUSHAD at EP (3), and modified UPX without magic
// string (5). A file can import an API 100,000 times and
// have 65,535 sections, and a result that is too large is
// not stored. So an API counts once, and a rule about
// sections stops at SECTIONS_PER_PACKING_RULE, where the
// cheapest one has reached the maximum of its category.
// score_strings checks C2 URL patterns with suspicious
// TLDs, shell commands, base64-encoded PE headers,
// persistence paths, and crypto wallet addresses.
// scored_phrases tells the string pass which of the phrases
// that the rules look for occur in a string. The rules go by
// these notes and not by the stored strings, because a file
// can hold more strings than are stored.
// score_sections flags RWX sections (5), empty names (3),
// unusual section counts (2), and zero-size code (4).
// score_entry_point flags EP outside .text (5), EP in last
// section (5), EP outside all sections (7), and TLS
// callbacks (3). score_anti_analysis checks
// IsDebuggerPresent (3), NtQueryInformationProcess (5), VM
// detection strings (3), sandbox evasion (3), timing APIs
// (3), Linux ptrace checks (5), and /proc/self analysis
// (3). score_yara weights malware/critical rules (10),
// packer rules (3), and suspicious rules (5). classify_risk
// maps totals to five RiskLevel bands: Benign (0-15), Low
// (16-35), Medium (36-55), High (56-75), Critical (76+).
// The level is Unknown when a pass that feeds the score has
// no result, because the points that pass would have added
// are missing and a low total proves nothing. MITRE
// technique mappings are deduplicated from import
// combinations and per-API mappings. generate_summary
// ranks the top 5 findings by points. Unit tests verify
// risk classification thresholds, category capping, empty
// scoring, missing inputs, summary generation, reverse
// shell and persistence scoring, YARA malware/packer
// scoring, entropy scoring, RWX section scoring, and full
// context population through all predecessor passes.
//
// Connects to:
//   pass.rs            - AnalysisPass trait, Sealed
//   context.rs         - AnalysisContext
//   formats/mod.rs     - FormatResult, FormatAnomaly
//   passes/imports.rs  - ImportResult, SUSPICIOUS_APIS,
//                         matches_api
//   passes/strings.rs  - StringResult
//   passes/entropy.rs  - EntropyResult
//   yara.rs            - YaraScanner, YaraMatch
//   types.rs           - RiskLevel, EntropyFlag,
//                         StringCategory
//   error.rs           - EngineError

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::context::AnalysisContext;
use crate::error::EngineError;
use crate::formats::{FormatAnomaly, FormatResult};
use crate::pass::{AnalysisPass, Sealed};
use crate::passes::entropy::EntropyResult;
use crate::passes::imports::{ImportEntry, ImportResult, SUSPICIOUS_APIS, matches_api, technique};
use crate::passes::strings::StringResult;
use crate::types::{BinaryFormat, EntropyFlag, RiskLevel, StringCategory};
use crate::yara::{YaraMatch, YaraScanner};

const IMPORT_MAX: u32 = 20;
const ENTROPY_MAX: u32 = 15;
const PACKING_MAX: u32 = 15;
const STRING_MAX: u32 = 10;
const SECTION_MAX: u32 = 10;
const ENTRY_POINT_MAX: u32 = 10;
const ANTI_ANALYSIS_MAX: u32 = 10;
const YARA_MAX: u32 = 10;

const INJECTION_CHAIN: u32 = 15;
const HOLLOWING_CHAIN: u32 = 15;
const CREDENTIAL_ACCESS: u32 = 12;
const ANTI_DEBUG_API: u32 = 8;
const COMMON_ANTI_DEBUG_API: u32 = 3;
const REGISTRY_RUN_KEYS: u32 = 7;
const NETWORK_DOWNLOAD: u32 = 6;
const VERY_FEW_IMPORTS: u32 = 5;
const APC_INJECTION: u32 = 8;
const LINUX_PTRACE: u32 = 8;
const LINUX_RWX_MEMORY: u32 = 5;
const LINUX_C2_CONNECTION: u32 = 10;
const LINUX_REVERSE_SHELL: u32 = 8;
const LINUX_NETWORK_LISTENER: u32 = 8;
const LINUX_DYNAMIC_LOADING: u32 = 5;
const LINUX_PROCESS_INJECTION: u32 = 15;

const HIGH_SECTION_ENTROPY: u32 = 6;
const HIGH_SECTION_ENTROPY_CAP: u32 = 2;
const VERY_HIGH_OVERALL_ENTROPY: u32 = 3;
const HIGH_ENTROPY_THRESHOLD: f64 = 7.0;
const VERY_HIGH_ENTROPY_THRESHOLD: f64 = 6.8;

const PACKER_SECTION_NAME: u32 = 5;
const SUSPICIOUS_SECTION_NAMES: u32 = 3;
const PACKER_SIGNATURE_MATCH: u32 = 3;
const EMPTY_RAW_WITH_VIRTUAL: u32 = 4;
const HIGH_VR_RATIO: u32 = 3;
const PUSHAD_EP: u32 = 3;
const MODIFIED_UPX: u32 = 5;
const SECTIONS_PER_PACKING_RULE: usize = PACKING_MAX.div_ceil(HIGH_VR_RATIO) as usize;

const C2_PATTERN: u32 = 5;
const SUSPICIOUS_COMMANDS: u32 = 3;
const BASE64_PE_HEADER: u32 = 4;
const PERSISTENCE_PATH: u32 = 3;
const CRYPTO_WALLET: u32 = 3;
const MAX_EVIDENCE_LENGTH: usize = 120;

const RWX_SECTION: u32 = 5;
const EMPTY_SECTION_NAME: u32 = 3;
const UNUSUAL_SECTION_COUNT: u32 = 2;
const ZERO_SIZE_CODE: u32 = 4;

const EP_OUTSIDE_TEXT: u32 = 5;
const EP_LAST_SECTION: u32 = 5;
const EP_OUTSIDE_ALL: u32 = 7;
const TLS_CALLBACKS: u32 = 3;

const IS_DEBUGGER_PRESENT: u32 = 3;
const NT_QUERY_INFO_PROCESS: u32 = 5;
const VM_DETECTION_STRINGS: u32 = 3;
const TIMING_CHECK_APIS: u32 = 3;
const SANDBOX_EVASION: u32 = 3;
const LINUX_PTRACE_CHECK: u32 = 5;
const PROC_SELF_ANALYSIS: u32 = 3;

const YARA_MALWARE_FAMILY: u32 = 10;
const YARA_PACKER_RULE: u32 = 3;
const YARA_SUSPICIOUS: u32 = 5;

const FEW_IMPORTS_THRESHOLD: usize = 3;
const MAX_NORMAL_SECTIONS: usize = 64;
const MAX_NORMAL_PE_SECTIONS: usize = 24;
const BENIGN_MAX: u32 = 15;
const LOW_MAX: u32 = 35;
const MEDIUM_MAX: u32 = 55;
const HIGH_MAX: u32 = 75;
const SUMMARY_TOP_N: usize = 5;

const SUSPICIOUS_TLDS: &[&str] = &[
    ".ru", ".cn", ".tk", ".pw", ".cc", ".top", ".xyz", ".buzz", ".onion",
];
const AUTHORITY_PUNCTUATION: &str = "-._~%:@";

const BASE64_MZ_PREFIXES: &[&str] = &["TVqQ", "TVpQ", "TVoA", "TVpB"];

const TIMING_CHECK_FUNCTIONS: &[&str] = &[
    "GetTickCount64",
    "GetTickCount",
    "QueryPerformanceCounter",
    "rdtsc",
];

pub(crate) const VM_STRINGS: &[&str] = &[
    "vmware",
    "virtualbox",
    "vboxcontrol",
    "vboxdisp",
    "vboxguest",
    "vboxhook",
    "vboxminird",
    "vboxmouse",
    "vboxmrxnp",
    "vboxogl",
    "vboxservice",
    "vboxsf",
    "vboxtray",
    "vboxvbox",
    "vboxvideo",
    "vboxwddm",
    "qemu",
    "hyper-v",
    "xenbus",
    "xenservice",
    "xenstore",
    "xenvmm",
];
pub(crate) const VBOX_FIRMWARE: &str = "VBOX";

pub(crate) const SANDBOX_STRINGS: &[&str] =
    &["sandbox", "cuckoo", "wireshark", "procmon", "sandboxie"];

pub(crate) const PROC_SELF_FILES: &[&str] = &["/proc/self/maps", "/proc/self/status"];
pub(crate) const TRACER_PID: &[&str] = &["tracerpid"];
const UPX_MAGIC: &[&str] = &["upx!"];

const SCORED_PHRASES: &[&[&str]] = &[
    VM_STRINGS,
    SANDBOX_STRINGS,
    PROC_SELF_FILES,
    TRACER_PID,
    UPX_MAGIC,
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatResult {
    pub total_score: u32,
    pub risk_level: RiskLevel,
    pub categories: Vec<ScoringCategory>,
    pub mitre_techniques: Vec<MitreMapping>,
    pub yara_matches: Vec<YaraMatch>,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoringCategory {
    pub name: String,
    pub score: u32,
    pub max_score: u32,
    pub details: Vec<ScoringDetail>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoringDetail {
    pub rule: String,
    pub points: u32,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MitreMapping {
    pub technique_id: String,
    pub technique_name: String,
    pub tactic: String,
    pub evidence: String,
}

pub struct ThreatPass {
    scanner: YaraScanner,
}

impl ThreatPass {
    pub fn new() -> Result<Self, EngineError> {
        Ok(Self {
            scanner: YaraScanner::new()?,
        })
    }
}

impl Sealed for ThreatPass {}

impl AnalysisPass for ThreatPass {
    fn name(&self) -> &'static str {
        "threat"
    }

    fn dependencies(&self) -> &[&'static str] {
        &["format", "imports", "strings", "entropy", "disasm"]
    }

    fn run(&self, ctx: &mut AnalysisContext) -> Result<(), EngineError> {
        let yara_matches = self.scanner.scan(ctx.data())?;

        let format_result = ctx.format_result.as_ref();
        let import_result = ctx.import_result.as_ref();
        let string_result = ctx.string_result.as_ref();
        let entropy_result = ctx.entropy_result.as_ref();

        let result = compute_threat_score(
            format_result,
            import_result,
            string_result,
            entropy_result,
            &yara_matches,
        );
        ctx.threat_result = Some(result);
        Ok(())
    }
}

pub fn compute_threat_score(
    format_result: Option<&FormatResult>,
    import_result: Option<&ImportResult>,
    string_result: Option<&StringResult>,
    entropy_result: Option<&EntropyResult>,
    yara_matches: &[YaraMatch],
) -> ThreatResult {
    let cat_import = score_imports(import_result, string_result);
    let cat_entropy = score_entropy(entropy_result);
    let cat_packing = score_packing(entropy_result, format_result, string_result);
    let cat_strings = score_strings(string_result);
    let cat_sections = score_sections(format_result);
    let cat_ep = score_entry_point(format_result);
    let cat_anti = score_anti_analysis(import_result, string_result);
    let cat_yara = score_yara(yara_matches);

    let categories = vec![
        cat_import,
        cat_entropy,
        cat_packing,
        cat_strings,
        cat_sections,
        cat_ep,
        cat_anti,
        cat_yara,
    ];

    let total_score: u32 = categories.iter().map(|c| c.score.min(c.max_score)).sum();

    let missing: Vec<&str> = [
        ("format", format_result.is_some()),
        ("imports", import_result.is_some()),
        ("strings", string_result.is_some()),
        ("entropy", entropy_result.is_some()),
    ]
    .into_iter()
    .filter_map(|(pass, has_result)| (!has_result).then_some(pass))
    .collect();
    let risk_level = if missing.is_empty() {
        classify_risk(total_score)
    } else {
        RiskLevel::Unknown
    };

    let mitre_techniques = import_result.map(map_techniques).unwrap_or_default();
    let summary = generate_summary(&categories, total_score, &risk_level, &missing);

    ThreatResult {
        total_score,
        risk_level,
        categories,
        mitre_techniques,
        yara_matches: yara_matches.to_vec(),
        summary,
    }
}

fn map_techniques(imports: &ImportResult) -> Vec<MitreMapping> {
    let combinations = imports
        .suspicious_combinations
        .iter()
        .map(|combo| (&combo.mitre_id, combo.apis.join(" + ")));
    let apis = imports
        .mitre_mappings
        .iter()
        .map(|mapping| (&mapping.technique_id, mapping.api.clone()));

    let mut seen = HashSet::new();
    combinations
        .chain(apis)
        .filter_map(|(id, evidence)| Some((technique(id)?, evidence)))
        .filter(|(technique, _)| seen.insert(technique.id))
        .map(|(technique, evidence)| MitreMapping {
            technique_id: technique.id.into(),
            technique_name: technique.name.into(),
            tactic: technique.tactics.into(),
            evidence,
        })
        .collect()
}

pub fn classify_risk(score: u32) -> RiskLevel {
    match score {
        0..=BENIGN_MAX => RiskLevel::Benign,
        16..=LOW_MAX => RiskLevel::Low,
        36..=MEDIUM_MAX => RiskLevel::Medium,
        56..=HIGH_MAX => RiskLevel::High,
        _ => RiskLevel::Critical,
    }
}

fn score_imports(
    import_result: Option<&ImportResult>,
    string_result: Option<&StringResult>,
) -> ScoringCategory {
    let mut details = Vec::new();
    let mut raw = 0u32;

    if let Some(ir) = import_result {
        for combo in &ir.suspicious_combinations {
            let points = match combo.name.as_str() {
                "Process Injection Chain" => INJECTION_CHAIN,
                "Process Hollowing" => HOLLOWING_CHAIN,
                "Credential Theft" => CREDENTIAL_ACCESS,
                "APC Injection" => APC_INJECTION,
                "DLL Injection" => ANTI_DEBUG_API,
                "Download and Execute" | "Download and Execute (WinInet)" => NETWORK_DOWNLOAD,
                "Registry Persistence" => REGISTRY_RUN_KEYS,
                "Service Persistence" => REGISTRY_RUN_KEYS,
                "Linux ptrace Injection" => LINUX_PTRACE,
                "Linux RWX Memory" => LINUX_RWX_MEMORY,
                "Linux C2 Connection" => LINUX_C2_CONNECTION,
                "Linux Reverse Shell" => LINUX_REVERSE_SHELL,
                "Linux Network Listener" => LINUX_NETWORK_LISTENER,
                "Linux Dynamic Loading" => LINUX_DYNAMIC_LOADING,
                "Linux Process Injection" => LINUX_PROCESS_INJECTION,
                _ => 3,
            };
            details.push(ScoringDetail {
                rule: format!("{} detected", combo.name),
                points,
                evidence: combo.apis.join(" + "),
            });
            raw += points;
        }

        for api in SUSPICIOUS_APIS.iter().filter(|a| a.tag == "anti-debug") {
            let Some(import) = find_import(ir, api.name) else {
                continue;
            };
            let points = if api.name == "NtQueryInformationProcess" {
                ANTI_DEBUG_API
            } else {
                COMMON_ANTI_DEBUG_API
            };
            details.push(ScoringDetail {
                rule: format!("Anti-debug API: {}", import.function),
                points,
                evidence: import.function.clone(),
            });
            raw += points;
        }

        if ir.statistics.total_imports < FEW_IMPORTS_THRESHOLD && ir.statistics.total_imports > 0 {
            details.push(ScoringDetail {
                rule: "Very few imports".into(),
                points: VERY_FEW_IMPORTS,
                evidence: format!("{} imports", ir.statistics.total_imports),
            });
            raw += VERY_FEW_IMPORTS;
        }
    }

    if let Some(sr) = string_result {
        let string_only_apis = SUSPICIOUS_APIS
            .iter()
            .filter(|api| sr.mentions_any(&[api.name]) && !imports_api(import_result, api.name))
            .count();
        if string_only_apis > 0 {
            details.push(ScoringDetail {
                rule: "Suspicious API strings (not imported)".into(),
                points: 3,
                evidence: format!("{string_only_apis} API names found in strings only"),
            });
            raw += 3;
        }
    }

    ScoringCategory {
        name: "Import/API Analysis".into(),
        score: raw.min(IMPORT_MAX),
        max_score: IMPORT_MAX,
        details,
    }
}

fn score_entropy(entropy_result: Option<&EntropyResult>) -> ScoringCategory {
    let mut details = Vec::new();
    let mut raw = 0u32;

    if let Some(er) = entropy_result {
        let mut high_count = 0u32;
        for section in &er.sections {
            if section.entropy > HIGH_ENTROPY_THRESHOLD && high_count < HIGH_SECTION_ENTROPY_CAP {
                details.push(ScoringDetail {
                    rule: format!("High entropy section: {}", section.name),
                    points: HIGH_SECTION_ENTROPY,
                    evidence: format!("entropy={:.2}", section.entropy),
                });
                raw += HIGH_SECTION_ENTROPY;
                high_count += 1;
            }
        }

        if er.overall_entropy > VERY_HIGH_ENTROPY_THRESHOLD {
            details.push(ScoringDetail {
                rule: "Very high overall entropy".into(),
                points: VERY_HIGH_OVERALL_ENTROPY,
                evidence: format!("overall={:.2}", er.overall_entropy),
            });
            raw += VERY_HIGH_OVERALL_ENTROPY;
        }
    }

    ScoringCategory {
        name: "Entropy Analysis".into(),
        score: raw.min(ENTROPY_MAX),
        max_score: ENTROPY_MAX,
        details,
    }
}

fn score_packing(
    entropy_result: Option<&EntropyResult>,
    format_result: Option<&FormatResult>,
    string_result: Option<&StringResult>,
) -> ScoringCategory {
    let mut details = Vec::new();
    let mut raw = 0u32;

    if let Some(er) = entropy_result {
        let flagged = |flag: EntropyFlag| {
            er.sections
                .iter()
                .filter(move |section| section.flags.contains(&flag))
                .take(SECTIONS_PER_PACKING_RULE)
        };
        for section in flagged(EntropyFlag::PackerSectionName) {
            details.push(ScoringDetail {
                rule: "Known packer section name".into(),
                points: PACKER_SECTION_NAME,
                evidence: section.name.clone(),
            });
            raw += PACKER_SECTION_NAME;
        }
        for section in flagged(EntropyFlag::EmptyRawData) {
            details.push(ScoringDetail {
                rule: "Empty raw with virtual size".into(),
                points: EMPTY_RAW_WITH_VIRTUAL,
                evidence: format!("section={} virtual={}", section.name, section.virtual_size),
            });
            raw += EMPTY_RAW_WITH_VIRTUAL;
        }
        for section in flagged(EntropyFlag::HighVirtualToRawRatio) {
            details.push(ScoringDetail {
                rule: "High virtual/raw ratio".into(),
                points: HIGH_VR_RATIO,
                evidence: format!(
                    "section={} ratio={:.1}",
                    section.name, section.virtual_to_raw_ratio
                ),
            });
            raw += HIGH_VR_RATIO;
        }
        let has_packer_section = flagged(EntropyFlag::PackerSectionName).next().is_some();

        let has_pushad = er
            .packing_indicators
            .iter()
            .any(|pi| pi.indicator_type == "entry_point");
        if has_pushad {
            details.push(ScoringDetail {
                rule: "PUSHAD at entry point".into(),
                points: PUSHAD_EP,
                evidence: "0x60 at EP".into(),
            });
            raw += PUSHAD_EP;
        }

        let has_upx_sections = er
            .packing_indicators
            .iter()
            .any(|pi| pi.packer_name.as_deref() == Some("UPX"));
        let has_upx_magic = string_result.is_some_and(|sr| sr.mentions_any(UPX_MAGIC));
        if has_packer_section && has_upx_sections && !has_upx_magic {
            details.push(ScoringDetail {
                rule: "Modified UPX".into(),
                points: MODIFIED_UPX,
                evidence: "UPX sections without UPX! magic".into(),
            });
            raw += MODIFIED_UPX;
        }
    }

    let signature = entropy_result
        .and_then(|er| er.packer_name.clone())
        .or_else(|| first_string(string_result?, &StringCategory::PackerSignature));
    if let Some(evidence) = signature {
        details.push(ScoringDetail {
            rule: "Packer signature match".into(),
            points: PACKER_SIGNATURE_MATCH,
            evidence,
        });
        raw += PACKER_SIGNATURE_MATCH;
    }

    if let Some(fr) = format_result {
        let suspicious_section_count = fr
            .anomalies
            .iter()
            .filter(|a| matches!(a, FormatAnomaly::SuspiciousSectionName { .. }))
            .count();
        if suspicious_section_count > 0 {
            details.push(ScoringDetail {
                rule: "Suspicious section names".into(),
                points: SUSPICIOUS_SECTION_NAMES,
                evidence: format!("{suspicious_section_count} suspicious section names"),
            });
            raw += SUSPICIOUS_SECTION_NAMES;
        }
    }

    ScoringCategory {
        name: "Packing Indicators".into(),
        score: raw.min(PACKING_MAX),
        max_score: PACKING_MAX,
        details,
    }
}

fn score_strings(string_result: Option<&StringResult>) -> ScoringCategory {
    let mut details = Vec::new();
    let mut raw = 0u32;

    if let Some(sr) = string_result {
        if sr.mentions_any(SUSPICIOUS_TLDS) {
            details.push(ScoringDetail {
                rule: "C2/malicious URL patterns".into(),
                points: C2_PATTERN,
                evidence: "URL with suspicious TLD".into(),
            });
            raw += C2_PATTERN;
        }

        if sr.has_category(&StringCategory::ShellCommand) {
            details.push(ScoringDetail {
                rule: "Suspicious shell commands".into(),
                points: SUSPICIOUS_COMMANDS,
                evidence: "Shell command strings found".into(),
            });
            raw += SUSPICIOUS_COMMANDS;
        }

        if sr.mentions_any(BASE64_MZ_PREFIXES) {
            details.push(ScoringDetail {
                rule: "Base64-encoded PE header".into(),
                points: BASE64_PE_HEADER,
                evidence: "TVqQ/TVpQ prefix in Base64".into(),
            });
            raw += BASE64_PE_HEADER;
        }

        if let Some(evidence) = first_string(sr, &StringCategory::PersistencePath) {
            details.push(ScoringDetail {
                rule: "Persistence paths".into(),
                points: PERSISTENCE_PATH,
                evidence,
            });
            raw += PERSISTENCE_PATH;
        }

        if sr.has_category(&StringCategory::CryptoWallet) {
            details.push(ScoringDetail {
                rule: "Crypto wallet addresses".into(),
                points: CRYPTO_WALLET,
                evidence: "BTC/ETH address patterns".into(),
            });
            raw += CRYPTO_WALLET;
        }
    }

    ScoringCategory {
        name: "String Analysis".into(),
        score: raw.min(STRING_MAX),
        max_score: STRING_MAX,
        details,
    }
}

fn score_sections(format_result: Option<&FormatResult>) -> ScoringCategory {
    let mut details = Vec::new();
    let mut raw = 0u32;

    if let Some(fr) = format_result {
        let has_rwx = fr
            .anomalies
            .iter()
            .any(|a| matches!(a, FormatAnomaly::RwxSection { .. }));
        if has_rwx {
            details.push(ScoringDetail {
                rule: "RWX section detected".into(),
                points: RWX_SECTION,
                evidence: "Read+Write+Execute section".into(),
            });
            raw += RWX_SECTION;
        }

        let has_empty_name = fr
            .anomalies
            .iter()
            .any(|a| matches!(a, FormatAnomaly::EmptySectionName { .. }));
        if has_empty_name {
            details.push(ScoringDetail {
                rule: "Empty/null section name".into(),
                points: EMPTY_SECTION_NAME,
                evidence: "Section with empty or null name".into(),
            });
            raw += EMPTY_SECTION_NAME;
        }

        let section_count = fr.sections.len();
        let is_object_file = fr.format == BinaryFormat::Elf && fr.segments.is_empty();
        let max_normal_sections = match fr.format {
            BinaryFormat::Pe => MAX_NORMAL_PE_SECTIONS,
            BinaryFormat::Elf | BinaryFormat::MachO => MAX_NORMAL_SECTIONS,
        };
        let has_too_many_sections = section_count > max_normal_sections && !is_object_file;
        if has_too_many_sections || section_count == 0 {
            details.push(ScoringDetail {
                rule: "Unusual section count".into(),
                points: UNUSUAL_SECTION_COUNT,
                evidence: format!("{section_count} sections"),
            });
            raw += UNUSUAL_SECTION_COUNT;
        }

        let has_zero_code = fr
            .sections
            .iter()
            .any(|s| (s.name == ".text" || s.name == ".code") && s.raw_size == 0);
        if has_zero_code {
            details.push(ScoringDetail {
                rule: "Zero-size code section".into(),
                points: ZERO_SIZE_CODE,
                evidence: ".text/.code with raw_size == 0".into(),
            });
            raw += ZERO_SIZE_CODE;
        }
    }

    ScoringCategory {
        name: "Section Anomalies".into(),
        score: raw.min(SECTION_MAX),
        max_score: SECTION_MAX,
        details,
    }
}

fn score_entry_point(format_result: Option<&FormatResult>) -> ScoringCategory {
    let mut details = Vec::new();
    let mut raw = 0u32;

    for anomaly in format_result.iter().flat_map(|fr| &fr.anomalies) {
        let (rule, points, evidence) = match anomaly {
            FormatAnomaly::EntryPointOutsideText { ep, section } => (
                "EP outside .text section",
                EP_OUTSIDE_TEXT,
                format!("EP=0x{ep:x} in section '{section}'"),
            ),
            FormatAnomaly::EntryPointInLastSection { ep, section } => (
                "EP in last section",
                EP_LAST_SECTION,
                format!("EP=0x{ep:x} in last section '{section}'"),
            ),
            FormatAnomaly::EntryPointOutsideSections { ep } => (
                "EP outside all sections",
                EP_OUTSIDE_ALL,
                format!("EP=0x{ep:x} not in any section"),
            ),
            FormatAnomaly::TlsCallbacksPresent { count } => (
                "TLS callbacks present",
                TLS_CALLBACKS,
                format!("{count} callbacks"),
            ),
            _ => continue,
        };
        details.push(ScoringDetail {
            rule: rule.into(),
            points,
            evidence,
        });
        raw += points;
    }

    ScoringCategory {
        name: "Entry Point Anomalies".into(),
        score: raw.min(ENTRY_POINT_MAX),
        max_score: ENTRY_POINT_MAX,
        details,
    }
}

fn score_anti_analysis(
    import_result: Option<&ImportResult>,
    string_result: Option<&StringResult>,
) -> ScoringCategory {
    let mut details = Vec::new();
    let mut raw = 0u32;

    let has_api = |name| {
        imports_api(import_result, name) || string_result.is_some_and(|sr| sr.mentions_any(&[name]))
    };

    if has_api("IsDebuggerPresent") {
        details.push(ScoringDetail {
            rule: "IsDebuggerPresent detected".into(),
            points: IS_DEBUGGER_PRESENT,
            evidence: "IsDebuggerPresent".into(),
        });
        raw += IS_DEBUGGER_PRESENT;
    }

    if has_api("NtQueryInformationProcess") {
        details.push(ScoringDetail {
            rule: "NtQueryInformationProcess detected".into(),
            points: NT_QUERY_INFO_PROCESS,
            evidence: "NtQueryInformationProcess".into(),
        });
        raw += NT_QUERY_INFO_PROCESS;
    }

    if let Some(sr) = string_result {
        if sr.mentions_any(VM_STRINGS) || sr.mentions_any(&[VBOX_FIRMWARE]) {
            details.push(ScoringDetail {
                rule: "VM detection strings".into(),
                points: VM_DETECTION_STRINGS,
                evidence: "VMware/VBox/QEMU/Hyper-V strings".into(),
            });
            raw += VM_DETECTION_STRINGS;
        }

        if sr.mentions_any(SANDBOX_STRINGS) {
            details.push(ScoringDetail {
                rule: "Sandbox evasion strings".into(),
                points: SANDBOX_EVASION,
                evidence: "sandbox/cuckoo/wireshark strings".into(),
            });
            raw += SANDBOX_EVASION;
        }

        if sr.mentions_any(TRACER_PID) {
            details.push(ScoringDetail {
                rule: "Linux ptrace anti-debug".into(),
                points: LINUX_PTRACE_CHECK,
                evidence: "TracerPid check detected".into(),
            });
            raw += LINUX_PTRACE_CHECK;
        }

        if sr.mentions_any(PROC_SELF_FILES) {
            details.push(ScoringDetail {
                rule: "/proc/self analysis".into(),
                points: PROC_SELF_ANALYSIS,
                evidence: "Process self-inspection detected".into(),
            });
            raw += PROC_SELF_ANALYSIS;
        }
    }

    let has_timing = import_result.is_some_and(|ir| {
        ir.imports.iter().any(|import| {
            TIMING_CHECK_FUNCTIONS
                .iter()
                .any(|name| import.function.contains(name))
        })
    });
    if has_timing {
        details.push(ScoringDetail {
            rule: "Timing check APIs".into(),
            points: TIMING_CHECK_APIS,
            evidence: "GetTickCount/QueryPerformanceCounter".into(),
        });
        raw += TIMING_CHECK_APIS;
    }

    ScoringCategory {
        name: "Anti-Analysis Indicators".into(),
        score: raw.min(ANTI_ANALYSIS_MAX),
        max_score: ANTI_ANALYSIS_MAX,
        details,
    }
}

fn score_yara(yara_matches: &[YaraMatch]) -> ScoringCategory {
    let mut details = Vec::new();
    let mut raw = 0u32;

    for ym in yara_matches {
        let category = ym.metadata.category.as_deref().unwrap_or("");
        let severity = ym.metadata.severity.as_deref().unwrap_or("");

        let points = if category == "malware" || severity == "critical" {
            YARA_MALWARE_FAMILY
        } else if category == "packer" {
            YARA_PACKER_RULE
        } else if category == "c2" || category == "credential-access" {
            YARA_SUSPICIOUS + 2
        } else {
            YARA_SUSPICIOUS
        };

        details.push(ScoringDetail {
            rule: format!("YARA: {}", ym.rule_name),
            points,
            evidence: ym.metadata.description.clone().unwrap_or_default(),
        });
        raw += points;
    }

    ScoringCategory {
        name: "YARA Signature Matches".into(),
        score: raw.min(YARA_MAX),
        max_score: YARA_MAX,
        details,
    }
}

pub(crate) fn scored_phrases(text: &str, category: &StringCategory) -> Vec<&'static str> {
    let lower = text.to_ascii_lowercase();
    let mut phrases: Vec<&'static str> = SCORED_PHRASES
        .iter()
        .copied()
        .flatten()
        .copied()
        .filter(|phrase| lower.contains(phrase))
        .collect();
    if text.contains(VBOX_FIRMWARE) {
        phrases.push(VBOX_FIRMWARE);
    }
    match category {
        StringCategory::Url => {
            let host = url_host(&lower);
            phrases.extend(SUSPICIOUS_TLDS.iter().filter(|tld| host.ends_with(**tld)));
        }
        StringCategory::EncodedData => phrases.extend(
            BASE64_MZ_PREFIXES
                .iter()
                .filter(|prefix| text.starts_with(**prefix)),
        ),
        StringCategory::SuspiciousApi => phrases.extend(
            SUSPICIOUS_APIS
                .iter()
                .map(|api| api.name)
                .filter(|name| matches_api(text, name)),
        ),
        _ => {}
    }
    phrases
}

fn url_host(url: &str) -> &str {
    let is_authority = |c: char| c.is_ascii_alphanumeric() || AUTHORITY_PUNCTUATION.contains(c);
    let (_, rest) = url.split_once("://").unwrap_or_default();
    let authority = rest.split(|c| !is_authority(c)).next().unwrap_or_default();
    let (_, host_and_port) = authority.rsplit_once('@').unwrap_or(("", authority));
    let (host, _) = host_and_port.split_once(':').unwrap_or((host_and_port, ""));
    host.trim_end_matches('.')
}

fn first_string(string_result: &StringResult, category: &StringCategory) -> Option<String> {
    let strings = &string_result.strings;
    let text = &strings.iter().find(|s| s.category == *category)?.value;
    Some(text[..text.floor_char_boundary(MAX_EVIDENCE_LENGTH)].to_string())
}

fn imports_api(import_result: Option<&ImportResult>, name: &str) -> bool {
    import_result.is_some_and(|ir| find_import(ir, name).is_some())
}

fn find_import<'a>(import_result: &'a ImportResult, api_name: &str) -> Option<&'a ImportEntry> {
    let mut imports = import_result.imports.iter();
    imports.find(|import| matches_api(&import.function, api_name))
}

fn generate_summary(
    categories: &[ScoringCategory],
    total_score: u32,
    risk_level: &RiskLevel,
    missing: &[&str],
) -> String {
    let mut all_details: Vec<(&str, &ScoringDetail)> = Vec::new();
    for cat in categories {
        for detail in &cat.details {
            all_details.push((&cat.name, detail));
        }
    }
    all_details.sort_by_key(|(_, detail)| std::cmp::Reverse(detail.points));

    let top: Vec<String> = all_details
        .iter()
        .take(SUMMARY_TOP_N)
        .map(|(_, d)| d.rule.clone())
        .collect();

    let gaps = if missing.is_empty() {
        String::new()
    } else {
        format!(" without {}", missing.join(", "))
    };
    let findings = if top.is_empty() {
        "No significant threat indicators detected".to_string()
    } else {
        top.join(", ")
    };

    format!("{risk_level} risk (score {total_score}/100{gaps}): {findings}")
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;

    use super::*;
    use crate::context::BinarySource;
    use crate::formats::{SectionInfo, SegmentInfo};
    use crate::passes::entropy::SectionEntropy;
    use crate::passes::imports::{ImportStatistics, SuspiciousCombination};
    use crate::passes::strings::{ExtractedString, StringPass, StringStatistics};
    use crate::types::{
        Architecture, BinaryFormat, Endianness, EntropyClassification, SectionPermissions,
        Severity, StringEncoding,
    };

    #[test]
    fn risk_level_classification() {
        assert_eq!(classify_risk(0), RiskLevel::Benign);
        assert_eq!(classify_risk(15), RiskLevel::Benign);
        assert_eq!(classify_risk(16), RiskLevel::Low);
        assert_eq!(classify_risk(35), RiskLevel::Low);
        assert_eq!(classify_risk(36), RiskLevel::Medium);
        assert_eq!(classify_risk(55), RiskLevel::Medium);
        assert_eq!(classify_risk(56), RiskLevel::High);
        assert_eq!(classify_risk(75), RiskLevel::High);
        assert_eq!(classify_risk(76), RiskLevel::Critical);
        assert_eq!(classify_risk(100), RiskLevel::Critical);
    }

    struct Inputs {
        format: FormatResult,
        imports: ImportResult,
        strings: StringResult,
        entropy: EntropyResult,
    }

    fn clean_inputs() -> Inputs {
        Inputs {
            format: FormatResult {
                format: BinaryFormat::Elf,
                architecture: Architecture::X86_64,
                bits: 64,
                endianness: Endianness::Little,
                entry_point: 0x1000,
                is_stripped: false,
                is_pie: false,
                has_debug_info: false,
                sections: vec![SectionInfo {
                    name: ".text".into(),
                    virtual_address: 0x1000,
                    virtual_size: 0x1000,
                    raw_offset: 0,
                    raw_size: 0x1000,
                    permissions: SectionPermissions {
                        read: true,
                        write: false,
                        execute: true,
                    },
                    sha256: String::new(),
                }],
                segments: vec![SegmentInfo {
                    name: Some("LOAD".into()),
                    virtual_address: 0x1000,
                    virtual_size: 0x1000,
                    file_offset: 0,
                    file_size: 0x1000,
                    permissions: SectionPermissions {
                        read: true,
                        write: false,
                        execute: true,
                    },
                }],
                anomalies: Vec::new(),
                pe_info: None,
                elf_info: None,
                macho_info: None,
                function_hints: Vec::new(),
            },
            imports: ImportResult {
                imports: Vec::new(),
                exports: Vec::new(),
                libraries: Vec::new(),
                suspicious_combinations: Vec::new(),
                mitre_mappings: Vec::new(),
                statistics: ImportStatistics {
                    total_imports: 0,
                    total_exports: 0,
                    suspicious_count: 0,
                    library_count: 0,
                },
            },
            strings: StringResult {
                strings: Vec::new(),
                statistics: StringStatistics {
                    total: 0,
                    by_encoding: HashMap::new(),
                    by_category: HashMap::new(),
                    suspicious_count: 0,
                },
                scored_phrases: HashSet::new(),
            },
            entropy: EntropyResult {
                overall_entropy: 5.0,
                sections: Vec::new(),
                packing_detected: false,
                packer_name: None,
                packing_indicators: Vec::new(),
            },
        }
    }

    fn score_without(inputs: &Inputs, missing: &str) -> ThreatResult {
        compute_threat_score(
            (missing != "format").then_some(&inputs.format),
            (missing != "imports").then_some(&inputs.imports),
            (missing != "strings").then_some(&inputs.strings),
            (missing != "entropy").then_some(&inputs.entropy),
            &[],
        )
    }

    fn strings_in(texts: &[&str]) -> StringResult {
        let data = texts.join("\0").into_bytes();
        let size = data.len() as u64;
        let source = BinarySource::Buffered(Arc::from(data));
        let mut ctx = AnalysisContext::new(source, String::new(), String::new(), size);
        StringPass.run(&mut ctx).unwrap();
        ctx.string_result.unwrap()
    }

    fn section_entropy(name: &str, flags: &[EntropyFlag]) -> SectionEntropy {
        SectionEntropy {
            name: name.into(),
            entropy: 7.9,
            size: 0,
            virtual_size: 0x1_0000,
            classification: EntropyClassification::Encrypted,
            virtual_to_raw_ratio: 0.0,
            is_anomalous: true,
            flags: flags.to_vec(),
        }
    }

    fn combination(name: &str) -> SuspiciousCombination {
        SuspiciousCombination {
            name: name.into(),
            description: String::new(),
            apis: Vec::new(),
            mitre_id: String::new(),
            severity: Severity::Critical,
        }
    }

    fn yara_match(category: &str, severity: &str) -> YaraMatch {
        YaraMatch {
            rule_name: format!("test_{category}"),
            tags: Vec::new(),
            metadata: crate::yara::YaraMetadata {
                description: None,
                category: Some(category.into()),
                severity: Some(severity.into()),
            },
            matched_strings: Vec::new(),
        }
    }

    fn worst_inputs() -> Inputs {
        let mut inputs = clean_inputs();
        let ep = inputs.format.entry_point;
        let section = String::from(".data");
        inputs.format.sections = vec![
            SectionInfo {
                raw_size: 0,
                ..inputs.format.sections[0].clone()
            };
            100
        ];
        inputs.format.anomalies = vec![
            FormatAnomaly::RwxSection {
                name: section.clone(),
            },
            FormatAnomaly::EmptySectionName { index: 1 },
            FormatAnomaly::EntryPointOutsideText {
                ep,
                section: section.clone(),
            },
            FormatAnomaly::EntryPointInLastSection { ep, section },
            FormatAnomaly::TlsCallbacksPresent { count: 2 },
        ];
        inputs.imports.suspicious_combinations = vec![
            combination("Process Injection Chain"),
            combination("Process Hollowing"),
        ];
        inputs.strings = strings_in(&[
            "http://c2.example.ru/",
            "cmd.exe /c whoami",
            "TVqQAAMAAAAEAAAA//8AALgAAAA=",
            "/etc/cron.d/updater",
            "0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
            "IsDebuggerPresent",
            "NtQueryInformationProcess",
            "VMware Tools",
            "TracerPid:",
        ]);
        inputs.entropy.overall_entropy = 7.9;
        inputs.entropy.sections = ["UPX0", "UPX1", "UPX2"]
            .map(|name| {
                section_entropy(
                    name,
                    &[EntropyFlag::PackerSectionName, EntropyFlag::EmptyRawData],
                )
            })
            .to_vec();
        inputs
    }

    #[test]
    fn every_category_stops_at_its_maximum() {
        const UNABLE_TO_EXCEED: &str = "Entropy Analysis";
        let inputs = worst_inputs();
        let result = compute_threat_score(
            Some(&inputs.format),
            Some(&inputs.imports),
            Some(&inputs.strings),
            Some(&inputs.entropy),
            &[
                yara_match("injection", "critical"),
                yara_match("malware", "high"),
            ],
        );

        for category in &result.categories {
            let points: u32 = category.details.iter().map(|d| d.points).sum();
            assert!(
                points > category.max_score || category.name == UNABLE_TO_EXCEED,
                "{} collected only {points} points",
                category.name
            );
            assert_eq!(category.score, category.max_score, "{}", category.name);
        }
        assert_eq!(result.categories.len(), 8);
        assert_eq!(result.total_score, 100);
        assert_eq!(result.risk_level, RiskLevel::Critical);
    }

    #[test]
    fn clean_binary_is_benign() {
        let result = score_without(&clean_inputs(), "nothing");
        assert_eq!(result.total_score, 0);
        assert_eq!(result.risk_level, RiskLevel::Benign);
        assert!(result.summary.contains("BENIGN"));
        assert!(result.summary.contains("0/100"));
    }

    #[test]
    fn missing_input_withholds_the_risk_level() {
        for pass in ["format", "imports", "strings", "entropy"] {
            let result = score_without(&clean_inputs(), pass);
            assert_eq!(result.risk_level, RiskLevel::Unknown, "{pass}");
            assert_eq!(
                result.summary,
                format!(
                    "UNKNOWN risk (score 0/100 without {pass}): \
                     No significant threat indicators detected"
                )
            );
        }
    }

    #[test]
    fn persistence_evidence_is_the_string_that_matched() {
        let mut inputs = clean_inputs();
        inputs.strings.strings.push(ExtractedString {
            value: "/etc/cron.d/updater".into(),
            offset: 0,
            encoding: StringEncoding::Ascii,
            length: 19,
            category: StringCategory::PersistencePath,
            is_suspicious: true,
            section: None,
        });
        let category = score_strings(Some(&inputs.strings));
        assert_eq!(category.score, PERSISTENCE_PATH);
        assert_eq!(category.details[0].evidence, "/etc/cron.d/updater");
    }

    #[test]
    fn reverse_shell_is_scored() {
        let mut inputs = clean_inputs();
        inputs.imports.suspicious_combinations = vec![combination("Linux Reverse Shell")];
        let category = score_imports(Some(&inputs.imports), None);
        assert_eq!(category.score, LINUX_REVERSE_SHELL);
    }

    #[test]
    fn anti_debug_api_counts_once_however_often_it_is_imported() {
        let mut inputs = clean_inputs();
        inputs.imports.imports = ["IsDebuggerPresent", "NtQueryInformationProcess"]
            .repeat(1_000)
            .into_iter()
            .map(|function| ImportEntry {
                library: String::new(),
                function: function.into(),
                address: None,
                ordinal: None,
                is_suspicious: true,
                threat_tags: vec!["anti-debug".into()],
            })
            .collect();
        let category = score_imports(Some(&inputs.imports), None);
        let rules: Vec<(&str, u32)> = category
            .details
            .iter()
            .map(|detail| (detail.rule.as_str(), detail.points))
            .collect();

        assert_eq!(
            rules,
            [
                ("Anti-debug API: IsDebuggerPresent", COMMON_ANTI_DEBUG_API),
                ("Anti-debug API: NtQueryInformationProcess", ANTI_DEBUG_API),
            ]
        );
    }

    #[test]
    fn packing_evidence_does_not_grow_with_the_number_of_sections() {
        for (flag, points) in [
            (EntropyFlag::PackerSectionName, PACKER_SECTION_NAME),
            (EntropyFlag::EmptyRawData, EMPTY_RAW_WITH_VIRTUAL),
            (EntropyFlag::HighVirtualToRawRatio, HIGH_VR_RATIO),
        ] {
            let mut inputs = clean_inputs();
            inputs.entropy.sections = vec![section_entropy("UPX0", &[flag]); 1_000];
            let category = score_packing(Some(&inputs.entropy), None, None);
            let listed = category.details.iter().filter(|d| d.points == points);

            assert_eq!(listed.count(), SECTIONS_PER_PACKING_RULE);
            assert_eq!(category.score, PACKING_MAX);
        }
    }

    #[test]
    fn suspicious_tld_counts_at_the_end_of_the_host_only() {
        for url in [
            "https://www.rust-lang.org/learn",
            "https://www.cnn.com/index.html",
            "https://www.rubyonrails.org/guides",
            "http://example.com/setup.ru",
            "http://example.com?next=.cn",
            "http://www.ru@example.com/",
        ] {
            let category = score_strings(Some(&strings_in(&[url])));
            assert_eq!(category.score, 0, "{url}");
        }
        for url in [
            "http://malware.ru/x",
            "HTTPS://MALWARE.RU",
            "http://malware.ru.:8080/x",
            "ftp://user:secret@malware.ru:21",
            "http://malware.ru?id=1",
            "http://%s.malware.ru/%d",
            "http://malware.ru,http://example.com",
        ] {
            let category = score_strings(Some(&strings_in(&[url])));
            assert_eq!(category.score, C2_PATTERN, "{url}");
        }
    }

    #[test]
    fn packer_signature_in_a_string_is_packing_evidence() {
        let inputs = clean_inputs();
        let strings = strings_in(&["COMPRESSED", ".MPRESS1"]);
        let category = score_packing(Some(&inputs.entropy), Some(&inputs.format), Some(&strings));

        assert_eq!(category.score, PACKER_SIGNATURE_MATCH);
        assert_eq!(category.details[0].evidence, ".MPRESS1");
    }

    #[test]
    fn packer_that_is_already_known_gets_its_signature_points_once() {
        let mut inputs = clean_inputs();
        inputs.entropy.packer_name = Some("MPRESS".into());
        let strings = strings_in(&[".MPRESS1"]);
        let category = score_packing(Some(&inputs.entropy), Some(&inputs.format), Some(&strings));

        assert_eq!(category.score, PACKER_SIGNATURE_MATCH);
        assert_eq!(category.details[0].evidence, "MPRESS");
    }

    #[test]
    fn empty_code_section_is_scored_with_its_virtual_size() {
        let mut inputs = clean_inputs();
        inputs.entropy.sections = vec![section_entropy(".code", &[EntropyFlag::EmptyRawData])];
        let category = score_packing(Some(&inputs.entropy), None, None);

        assert_eq!(category.score, EMPTY_RAW_WITH_VIRTUAL);
        assert_eq!(category.details[0].evidence, "section=.code virtual=65536");
    }

    #[test]
    fn section_count_is_judged_by_the_format() {
        const ORDINARY: u32 = 0;
        let mut fr = clean_inputs().format;
        for (format, count, score) in [
            (BinaryFormat::Pe, 24, ORDINARY),
            (BinaryFormat::Pe, 25, UNUSUAL_SECTION_COUNT),
            (BinaryFormat::Elf, 64, ORDINARY),
            (BinaryFormat::Elf, 65, UNUSUAL_SECTION_COUNT),
            (BinaryFormat::Elf, 0, UNUSUAL_SECTION_COUNT),
            (BinaryFormat::MachO, 64, ORDINARY),
            (BinaryFormat::MachO, 65, UNUSUAL_SECTION_COUNT),
        ] {
            let text = clean_inputs().format.sections[0].clone();
            fr.format = format;
            fr.sections = vec![text; count];
            assert_eq!(
                score_sections(Some(&fr)).score,
                score,
                "{} {count}",
                fr.format
            );
        }
    }

    #[test]
    fn object_file_may_have_any_number_of_sections() {
        let mut fr = clean_inputs().format;
        fr.segments.clear();
        fr.sections = vec![fr.sections[0].clone(); 1_000];
        assert_eq!(score_sections(Some(&fr)).score, 0);
    }

    #[test]
    fn virtual_machine_names_are_not_found_inside_other_words() {
        for text in [
            "_ZN11QVBoxLayoutC1Ev",
            "gtk_vbox_new",
            "checkStaleIndexEntries",
            "glGetTexEnvfv",
            "net/http.muxEntry",
        ] {
            let category = score_anti_analysis(None, Some(&strings_in(&[text])));
            assert_eq!(category.score, 0, "{text}");
        }
        for text in [
            "VBoxVBoxVBox",
            "VBoxGuest.sys",
            "VBoxMouse.sys",
            "VBoxSF.sys",
            "VBoxVideo.sys",
            "VBoxWddm.sys",
            "VBoxControl.exe",
            "VBoxService.exe",
            "VBoxTray.exe",
            "vboxdisp.dll",
            "vboxhook.dll",
            "vboxmrxnp.dll",
            "vboxogl.dll",
            "\\\\.\\VBoxMiniRdrDN",
            "\\\\.\\pipe\\VBoxMiniRdDN",
            "VBOX HARDDISK",
            "HARDWARE\\ACPI\\DSDT\\VBOX__",
            "XenVMMXenVMM",
            "vmware svga",
            "Microsoft Hyper-V",
        ] {
            let category = score_anti_analysis(None, Some(&strings_in(&[text])));
            assert_eq!(category.score, VM_DETECTION_STRINGS, "{text}");
        }
    }

    #[test]
    fn yara_scoring_malware() {
        let cat = score_yara(&[yara_match("malware", "critical")]);
        assert_eq!(cat.score, YARA_MALWARE_FAMILY);
    }

    #[test]
    fn yara_scoring_packer() {
        let cat = score_yara(&[yara_match("packer", "medium")]);
        assert_eq!(cat.score, YARA_PACKER_RULE);
    }

    #[test]
    fn entropy_scoring() {
        let mut er = clean_inputs().entropy;
        er.overall_entropy = 7.2;
        er.sections = vec![section_entropy(".text", &[EntropyFlag::HighEntropy])];
        let cat = score_entropy(Some(&er));
        assert_eq!(cat.score, HIGH_SECTION_ENTROPY + VERY_HIGH_OVERALL_ENTROPY);
    }

    #[test]
    fn section_rwx_scoring() {
        let mut fr = clean_inputs().format;
        fr.anomalies.push(FormatAnomaly::RwxSection {
            name: ".text".into(),
        });
        let cat = score_sections(Some(&fr));
        assert_eq!(cat.score, RWX_SECTION);
    }

    #[test]
    fn threat_pass_populates_context() {
        fn load_fixture(name: &str) -> Vec<u8> {
            let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"),);
            std::fs::read(&path).unwrap_or_else(|e| panic!("fixture {path}: {e}"))
        }

        let data = load_fixture("hello_elf");
        let size = data.len() as u64;
        let mut ctx = AnalysisContext::new(
            BinarySource::Buffered(Arc::from(data)),
            "deadbeef".into(),
            "test.bin".into(),
            size,
        );

        crate::passes::format::FormatPass.run(&mut ctx).unwrap();
        crate::passes::imports::ImportPass.run(&mut ctx).unwrap();
        crate::passes::strings::StringPass.run(&mut ctx).unwrap();
        crate::passes::entropy::EntropyPass.run(&mut ctx).unwrap();
        crate::passes::disasm::DisasmPass.run(&mut ctx).unwrap();

        assert!(ctx.threat_result.is_none());
        ThreatPass::new().unwrap().run(&mut ctx).unwrap();
        assert!(ctx.threat_result.is_some());

        let result = ctx.threat_result.unwrap();
        assert_eq!(result.categories.len(), 8);
        assert!(result.total_score <= 100);
    }
}
