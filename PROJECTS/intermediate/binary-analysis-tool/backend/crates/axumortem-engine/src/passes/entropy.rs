// ©AngelaMos | 2026
// entropy.rs
//
// Shannon entropy analysis and packing detection pass
//
// EntropyPass depends on format and computes Shannon entropy for the overall binary and each
// section individually. When there are no sections, or the file has an entry point outside all of
// them, it also measures each loaded segment and lists it under a name like LOAD[2], so a section
// and the segment around it can both be in the result. ByteCounts reads the file once and keeps
// running byte counts, so the entropy of any range costs the same however many sections claim it.
// shannon_entropy calculates bits-per-byte over a 256-bucket frequency distribution.
// classify_entropy maps values to five bands: Plaintext (<3.5), NativeCode (<6.8), Compressed
// (<7.0), Packed (<7.2), and Encrypted (>=7.2). Per-section analysis flags anomalies via
// EntropyFlag: HighEntropy (>7.0), HighVirtualToRawRatio (>10x), EmptyRawData (code that is not in
// the file; for data that is normal, as in .bss), Rwx (read+write+execute permissions), and
// PackerSectionName (a name that packer_of_section knows). Missing code only counts next to code
// that could unpack it; a separate debug file, such as a dSYM, has none at all. A packed ELF has no
// sections to name, so PACKER_HEADERS adds the magic UPX writes right behind the program headers;
// it counts only next to a high-entropy region, because any program may mention the name of a
// packer. Structural packing indicators track empty-raw-with-executable-virtual sections and high
// virtual-to-raw ratios; two or more structural indicators trigger packing_detected. The first byte
// at the entry point is compared with PUSHAD (0x60), a classic packer stub marker. Unit tests
// verify zero-entropy, uniform distribution (~8.0 bits), empty data, range entropy, classification
// thresholds, packer header detection, high entropy flagging, UPX packer detection, missing code,
// ELF entropy analysis, and context population.
//
// Connects to:
//   pass.rs        - AnalysisPass trait, Sealed
//   context.rs     - AnalysisContext
//   formats/mod.rs - SectionInfo, analysis_regions, entry_section, packer_of_section
//   types.rs       - EntropyClassification, EntropyFlag
//   error.rs       - EngineError

use serde::{Deserialize, Serialize};

use crate::context::AnalysisContext;
use crate::error::EngineError;
use crate::formats::{SectionInfo, entry_section, packer_of_section};
use crate::pass::{AnalysisPass, Sealed};
use crate::types::{EntropyClassification, EntropyFlag};

const PLAINTEXT_MAX: f64 = 3.5;
const NATIVE_CODE_MAX: f64 = 6.8;
const COMPRESSED_MAX: f64 = 7.0;
const PACKED_MAX: f64 = 7.2;

const HIGH_ENTROPY_THRESHOLD: f64 = 7.0;
const VIRTUAL_RAW_RATIO_THRESHOLD: f64 = 10.0;

const BYTE_RANGE: usize = 256;
const COUNT_BLOCK_SIZE: usize = 4_096;

const STRUCTURAL_INDICATORS_FOR_PACKING: usize = 2;

const PUSHAD_OPCODE: u8 = 0x60;

const PACKER_HEADERS: &[(&str, &str)] = &[("UPX!", "UPX")];
const PACKER_HEADER_WINDOW: usize = 4_096;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntropyResult {
    pub overall_entropy: f64,
    pub sections: Vec<SectionEntropy>,
    pub packing_detected: bool,
    pub packer_name: Option<String>,
    pub packing_indicators: Vec<PackingIndicator>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SectionEntropy {
    pub name: String,
    pub entropy: f64,
    pub size: u64,
    pub virtual_size: u64,
    pub classification: EntropyClassification,
    pub virtual_to_raw_ratio: f64,
    pub is_anomalous: bool,
    pub flags: Vec<EntropyFlag>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackingIndicator {
    pub indicator_type: String,
    pub description: String,
    pub evidence: String,
    pub packer_name: Option<String>,
}

pub struct EntropyPass;

impl Sealed for EntropyPass {}

impl AnalysisPass for EntropyPass {
    fn name(&self) -> &'static str {
        "entropy"
    }

    fn dependencies(&self) -> &[&'static str] {
        &["format"]
    }

    fn run(&self, ctx: &mut AnalysisContext) -> Result<(), EngineError> {
        let format_result =
            ctx.format_result
                .as_ref()
                .ok_or_else(|| EngineError::MissingDependency {
                    pass: "entropy".into(),
                    dependency: "format".into(),
                })?;

        let data = ctx.data();
        let regions = format_result.analysis_regions();
        let result = analyze_entropy(data, &regions, format_result.entry_point);
        ctx.entropy_result = Some(result);
        Ok(())
    }
}

fn analyze_entropy(data: &[u8], sections: &[SectionInfo], entry_point: u64) -> EntropyResult {
    let counts = ByteCounts::new(data);
    let overall_entropy = counts.entropy(0, data.len() as u64);
    let has_code = sections
        .iter()
        .any(|s| s.permissions.execute && s.raw_size > 0);
    let mut section_entropies = Vec::new();
    let mut packing_indicators = Vec::new();
    let mut packer_name: Option<String> = None;
    let mut structural_count = 0;

    for section in sections {
        let entropy = counts.entropy(section.raw_offset, section.raw_size);
        let classification = classify_entropy(entropy);
        let vr_ratio = if section.raw_size > 0 {
            section.virtual_size as f64 / section.raw_size as f64
        } else {
            0.0
        };

        let is_empty_code = has_code
            && section.permissions.execute
            && section.raw_size == 0
            && section.virtual_size > 0;

        let mut flags = Vec::new();

        if entropy > HIGH_ENTROPY_THRESHOLD {
            flags.push(EntropyFlag::HighEntropy);
        }
        if vr_ratio > VIRTUAL_RAW_RATIO_THRESHOLD {
            flags.push(EntropyFlag::HighVirtualToRawRatio);
        }
        if is_empty_code {
            flags.push(EntropyFlag::EmptyRawData);
        }
        if section.permissions.is_rwx() {
            flags.push(EntropyFlag::Rwx);
        }

        if let Some(packer) = packer_of_section(&section.name) {
            flags.push(EntropyFlag::PackerSectionName);
            packing_indicators.push(PackingIndicator {
                indicator_type: "section_name".into(),
                description: format!("Section name matches {packer} packer"),
                evidence: section.name.clone(),
                packer_name: Some(packer.into()),
            });
            if packer_name.is_none() {
                packer_name = Some(packer.into());
            }
        }

        if is_empty_code {
            structural_count += 1;
            packing_indicators.push(PackingIndicator {
                indicator_type: "structural".into(),
                description: "Empty raw data with executable \
                     virtual section"
                    .into(),
                evidence: format!(
                    "section={} raw=0 virtual={}",
                    section.name, section.virtual_size
                ),
                packer_name: None,
            });
        }

        if vr_ratio > VIRTUAL_RAW_RATIO_THRESHOLD {
            structural_count += 1;
            packing_indicators.push(PackingIndicator {
                indicator_type: "structural".into(),
                description: "High virtual to raw size ratio".into(),
                evidence: format!("section={} ratio={vr_ratio:.1}", section.name),
                packer_name: None,
            });
        }

        let is_anomalous = !flags.is_empty();

        section_entropies.push(SectionEntropy {
            name: section.name.clone(),
            entropy,
            size: section.raw_size,
            virtual_size: section.virtual_size,
            classification,
            virtual_to_raw_ratio: vr_ratio,
            is_anomalous,
            flags,
        });
    }

    if let Some(ep_section) = entry_section(sections, entry_point) {
        let ep_file_offset = entry_point
            .wrapping_sub(ep_section.virtual_address)
            .wrapping_add(ep_section.raw_offset);
        if let Some(&first_byte) = data.get(ep_file_offset as usize)
            && first_byte == PUSHAD_OPCODE
        {
            packing_indicators.push(PackingIndicator {
                indicator_type: "entry_point".into(),
                description: "PUSHAD at entry point".into(),
                evidence: format!(
                    "byte 0x{PUSHAD_OPCODE:02x} \
                             at EP offset 0x{ep_file_offset:x}"
                ),
                packer_name: None,
            });
        }
    }

    let has_high_entropy = section_entropies
        .iter()
        .any(|s| s.flags.contains(&EntropyFlag::HighEntropy));
    if packer_name.is_none()
        && has_high_entropy
        && let Some((magic, packer, offset)) = find_packer_header(data)
    {
        packing_indicators.push(PackingIndicator {
            indicator_type: "signature".into(),
            description: format!("{packer} header in front of high-entropy data"),
            evidence: format!("{magic} at offset 0x{offset:x}"),
            packer_name: Some(packer.into()),
        });
        packer_name = Some(packer.into());
    }

    let packing_detected =
        packer_name.is_some() || structural_count >= STRUCTURAL_INDICATORS_FOR_PACKING;

    EntropyResult {
        overall_entropy,
        sections: section_entropies,
        packing_detected,
        packer_name,
        packing_indicators,
    }
}

struct ByteCounts<'a> {
    data: &'a [u8],
    before_block: Vec<[u32; BYTE_RANGE]>,
}

impl<'a> ByteCounts<'a> {
    fn new(data: &'a [u8]) -> Self {
        let mut counts = [0; BYTE_RANGE];
        let mut before_block = vec![counts];
        for block in data.chunks_exact(COUNT_BLOCK_SIZE) {
            add_bytes(&mut counts, block);
            before_block.push(counts);
        }
        Self { data, before_block }
    }

    fn before(&self, offset: usize) -> [u32; BYTE_RANGE] {
        let block = offset / COUNT_BLOCK_SIZE;
        let mut counts = self.before_block[block];
        add_bytes(&mut counts, &self.data[block * COUNT_BLOCK_SIZE..offset]);
        counts
    }

    fn entropy(&self, offset: u64, size: u64) -> f64 {
        let end = offset.saturating_add(size);
        if size == 0 || end > self.data.len() as u64 {
            return 0.0;
        }
        let mut counts = self.before(end as usize);
        for (count, earlier) in counts.iter_mut().zip(self.before(offset as usize)) {
            *count -= earlier;
        }
        shannon_entropy(&counts, size)
    }
}

fn add_bytes(counts: &mut [u32; BYTE_RANGE], bytes: &[u8]) {
    for &byte in bytes {
        counts[byte as usize] += 1;
    }
}

fn shannon_entropy(counts: &[u32; BYTE_RANGE], size: u64) -> f64 {
    counts
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let p = f64::from(count) / size as f64;
            -p * p.log2()
        })
        .sum()
}

fn find_packer_header(data: &[u8]) -> Option<(&'static str, &'static str, usize)> {
    let start = &data[..data.len().min(PACKER_HEADER_WINDOW)];
    PACKER_HEADERS.iter().find_map(|&(magic, packer)| {
        start
            .windows(magic.len())
            .position(|window| window == magic.as_bytes())
            .map(|offset| (magic, packer, offset))
    })
}

fn classify_entropy(entropy: f64) -> EntropyClassification {
    if entropy < PLAINTEXT_MAX {
        EntropyClassification::Plaintext
    } else if entropy < NATIVE_CODE_MAX {
        EntropyClassification::NativeCode
    } else if entropy < COMPRESSED_MAX {
        EntropyClassification::Compressed
    } else if entropy < PACKED_MAX {
        EntropyClassification::Packed
    } else {
        EntropyClassification::Encrypted
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::context::BinarySource;
    use crate::types::SectionPermissions;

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

    fn entropy_of(data: &[u8]) -> f64 {
        ByteCounts::new(data).entropy(0, data.len() as u64)
    }

    #[test]
    fn entropy_all_zeros() {
        let data = vec![0u8; 1024];
        assert!(entropy_of(&data) < 0.001);
    }

    #[test]
    fn entropy_uniform_distribution() {
        let data: Vec<u8> = (0..=255u8).cycle().take(1024).collect();
        let e = entropy_of(&data);
        assert!(
            (e - 8.0).abs() < 0.01,
            "uniform distribution should be ~8.0, got {e}"
        );
    }

    #[test]
    fn entropy_empty_data() {
        assert!(
            entropy_of(&[]) < 0.001,
            "empty data should have zero entropy"
        );
    }

    #[test]
    fn entropy_of_a_range_ignores_the_bytes_around_it() {
        let data: Vec<u8> = (0..3 * COUNT_BLOCK_SIZE as u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8 & 0x3f)
            .collect();
        let counts = ByteCounts::new(&data);
        let block = COUNT_BLOCK_SIZE;
        for (start, end) in [
            (0, 1),
            (0, data.len()),
            (5, block - 5),
            (block - 1, block + 1),
            (block, 2 * block),
            (7, 2 * block + 9),
        ] {
            let range = counts.entropy(start as u64, (end - start) as u64);
            let alone = entropy_of(&data[start..end]);
            assert!((range - alone).abs() < 1e-9, "{start}..{end}");
        }
        assert_eq!(counts.entropy(1, data.len() as u64), 0.0);
        assert_eq!(counts.entropy(u64::MAX, 2), 0.0);
    }

    #[test]
    fn packer_header_counts_only_before_high_entropy_data() {
        let region = |size: usize| SectionInfo {
            name: "LOAD[0]".into(),
            virtual_address: 0x1000,
            virtual_size: size as u64,
            raw_offset: 0,
            raw_size: size as u64,
            permissions: SectionPermissions {
                read: true,
                write: false,
                execute: true,
            },
            sha256: String::new(),
        };
        let mut packed = b"UPX!".to_vec();
        packed.extend((0..=255u8).cycle().take(8_192));
        let mut mention = b"UPX!".to_vec();
        mention.resize(8_192, b' ');
        let mut late = vec![0u8; PACKER_HEADER_WINDOW];
        late.extend(&packed);

        for (data, packer) in [(packed, Some("UPX")), (mention, None), (late, None)] {
            let result = analyze_entropy(&data, &[region(data.len())], 0x1000);
            assert_eq!(result.packer_name.as_deref(), packer);
            assert_eq!(result.packing_detected, packer.is_some());
        }
    }

    #[test]
    fn entropy_classification_thresholds() {
        assert_eq!(classify_entropy(2.0), EntropyClassification::Plaintext);
        assert_eq!(classify_entropy(5.0), EntropyClassification::NativeCode);
        assert_eq!(classify_entropy(6.5), EntropyClassification::NativeCode);
        assert_eq!(classify_entropy(6.9), EntropyClassification::Compressed);
        assert_eq!(classify_entropy(7.1), EntropyClassification::Packed);
        assert_eq!(classify_entropy(7.5), EntropyClassification::Encrypted);
    }

    #[test]
    fn section_flags_high_entropy() {
        let sections = vec![SectionInfo {
            name: ".text".into(),
            virtual_address: 0x1000,
            virtual_size: 0x1000,
            raw_offset: 0,
            raw_size: 256,
            permissions: SectionPermissions {
                read: true,
                write: false,
                execute: true,
            },
            sha256: String::new(),
        }];

        let data: Vec<u8> = (0..=255u8).cycle().take(256).collect();
        let result = analyze_entropy(&data, &sections, 0x1000);
        let text_section = &result.sections[0];
        assert!(text_section.entropy > HIGH_ENTROPY_THRESHOLD);
        assert!(text_section.flags.contains(&EntropyFlag::HighEntropy));
        assert!(text_section.is_anomalous);
    }

    #[test]
    fn packer_detection_by_section_name() {
        let sections = vec![
            SectionInfo {
                name: "UPX0".into(),
                virtual_address: 0x1000,
                virtual_size: 0x10000,
                raw_offset: 0,
                raw_size: 0,
                permissions: SectionPermissions {
                    read: true,
                    write: true,
                    execute: true,
                },
                sha256: String::new(),
            },
            SectionInfo {
                name: "UPX1".into(),
                virtual_address: 0x11000,
                virtual_size: 0x5000,
                raw_offset: 0x200,
                raw_size: 0x4000,
                permissions: SectionPermissions {
                    read: true,
                    write: false,
                    execute: true,
                },
                sha256: String::new(),
            },
        ];

        let data = vec![0u8; 0x4200];
        let result = analyze_entropy(&data, &sections, 0x11000);
        assert!(result.packing_detected);
        assert_eq!(result.packer_name, Some("UPX".into()));
        assert!(!result.packing_indicators.is_empty());
        assert_eq!(result.sections[0].virtual_size, 0x10000);
        assert!(
            result.sections[0]
                .flags
                .contains(&EntropyFlag::EmptyRawData)
        );
    }

    #[test]
    fn data_without_file_contents_is_not_flagged() {
        let sections = [SectionInfo {
            name: ".bss".into(),
            virtual_address: 0x4000,
            virtual_size: 0x100,
            raw_offset: 0,
            raw_size: 0,
            permissions: SectionPermissions {
                read: true,
                write: true,
                execute: false,
            },
            sha256: String::new(),
        }];
        let result = analyze_entropy(&[], &sections, 0);

        assert!(result.sections[0].flags.is_empty());
        assert!(!result.sections[0].is_anomalous);
        assert!(result.packing_indicators.is_empty());
    }

    #[test]
    fn missing_code_is_flagged_only_next_to_code_that_can_unpack_it() {
        let code = |name: &str, raw_size: u64| SectionInfo {
            name: name.into(),
            virtual_address: 0x1000,
            virtual_size: 16,
            raw_offset: 0,
            raw_size,
            permissions: SectionPermissions {
                read: true,
                write: false,
                execute: true,
            },
            sha256: String::new(),
        };
        let packed = [code(".empty", 0), code(".stub", 16)];
        let debug_file = [code(".plt", 0), code(".text", 0)];

        for (sections, flagged) in [(packed, vec![".empty"]), (debug_file, vec![])] {
            let result = analyze_entropy(&[0; 16], &sections, 0);
            let names: Vec<&str> = result
                .sections
                .iter()
                .filter(|s| s.flags.contains(&EntropyFlag::EmptyRawData))
                .map(|s| s.name.as_str())
                .collect();
            assert_eq!(names, flagged);
            assert!(!result.packing_detected);
        }
    }

    #[test]
    fn pushad_counts_only_at_an_entry_point_in_a_mapped_section() {
        for (is_mapped, entry_point, indicators) in
            [(true, 1, 1), (true, 0, 0), (false, 1, 0), (false, 0, 0)]
        {
            let section = SectionInfo {
                name: ".text".into(),
                virtual_address: 0,
                virtual_size: 4,
                raw_offset: 0,
                raw_size: 4,
                permissions: SectionPermissions {
                    read: is_mapped,
                    write: false,
                    execute: is_mapped,
                },
                sha256: String::new(),
            };
            let result = analyze_entropy(&[PUSHAD_OPCODE; 4], &[section], entry_point);
            assert_eq!(
                result.packing_indicators.len(),
                indicators,
                "mapped: {is_mapped}, entry point: {entry_point}"
            );
        }
    }

    #[test]
    fn elf_entropy_analysis() {
        let data = load_fixture("hello_elf");
        let format_result = crate::formats::parse_format(&data).unwrap();
        let result = analyze_entropy(&data, &format_result.sections, format_result.entry_point);

        assert!(result.overall_entropy > 0.0);
        assert!(!result.sections.is_empty());
        assert!(!result.packing_detected);
    }

    #[test]
    fn entropy_pass_populates_context() {
        let data = load_fixture("hello_elf");
        let mut ctx = make_ctx(data);

        crate::passes::format::FormatPass.run(&mut ctx).unwrap();
        assert!(ctx.format_result.is_some());

        EntropyPass.run(&mut ctx).unwrap();
        assert!(ctx.entropy_result.is_some());

        let result = ctx.entropy_result.unwrap();
        assert!(result.overall_entropy > 0.0);
    }
}
