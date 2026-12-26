// ©AngelaMos | 2026
// mod.rs
//
// Helpers shared by the engine integration tests
//
// load_fixture reads a binary from tests/fixtures. analyze
// runs all six passes over a byte buffer. failed_passes,
// import_names, and scored_rules pull the values most tests
// compare out of a finished run. The ELF constants are the
// offsets of fields in a 64-bit ELF header, and pe_header
// finds the header of a PE, so a test can change what they
// say.

#![allow(dead_code)]

use std::sync::LazyLock;

use axumortem_engine::AnalysisEngine;
use axumortem_engine::context::AnalysisContext;
use axumortem_engine::pass::PassReport;

pub const ELF_ENTRY: usize = 0x18;
pub const ELF_PHOFF: usize = 0x20;
pub const ELF_SHOFF: usize = 0x28;
pub const ELF_PHNUM: usize = 0x38;
pub const ELF_SHNUM: usize = 0x3c;
pub const ELF_SHSTRNDX: usize = 0x3e;

const PE_POINTER: usize = 0x3c;

pub fn load_fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"),);
    std::fs::read(&path).unwrap_or_else(|e| panic!("fixture {path}: {e}"))
}

pub fn pe_header(pe: &[u8]) -> usize {
    u32::from_le_bytes(pe[PE_POINTER..PE_POINTER + 4].try_into().unwrap()) as usize
}

pub fn analyze(data: &[u8]) -> (AnalysisContext, PassReport) {
    static ENGINE: LazyLock<AnalysisEngine> = LazyLock::new(|| AnalysisEngine::new().unwrap());
    ENGINE.analyze(data, "sample")
}

pub fn failed_passes(report: &PassReport) -> Vec<&'static str> {
    report.failed_passes().iter().map(|p| p.name).collect()
}

pub fn import_names(ctx: &AnalysisContext) -> Vec<String> {
    ctx.import_result
        .as_ref()
        .unwrap()
        .imports
        .iter()
        .map(|import| import.function.clone())
        .collect()
}

pub fn scored_rules(ctx: &AnalysisContext, category: &str) -> Vec<String> {
    ctx.threat_result
        .as_ref()
        .unwrap()
        .categories
        .iter()
        .find(|c| c.name == category)
        .unwrap()
        .details
        .iter()
        .map(|rule| format!("+{} {} | {}", rule.points, rule.rule, rule.evidence))
        .collect()
}
