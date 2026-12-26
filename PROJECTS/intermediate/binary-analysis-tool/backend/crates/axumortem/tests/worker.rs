// ©AngelaMos | 2026
// worker.rs
//
// Tests of the analysis process as the server starts it
//
// Each test runs the built binary with the worker command,
// writes a file to its standard input, and looks at the exit
// status and the JSON report. One looks at the limits of the
// process instead, while it still waits for the file.
// import_bomb builds a PE whose import directories all share
// one long lookup table; the parser multiplies the two
// lengths in memory, which only the memory limit of the
// process can stop.
//
// Connects to:
//   src/worker.rs - run, confine, Report
//   common/mod.rs - fixture

mod common;

use std::io::Write;
use std::process::{Child, Command, Output, Stdio};

use common::fixture;
use serde_json::Value;

const DEFAULT_LIMIT: &str = "402653184";

fn start(memory_limit: &str) -> Child {
    Command::new(env!("CARGO_BIN_EXE_axumortem"))
        .args(["analyze-upload", memory_limit])
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

fn analyze(data: &[u8], memory_limit: &str) -> Output {
    let mut child = start(memory_limit);
    let mut input = child.stdin.take().unwrap();
    let _ = input.write_all(data);
    drop(input);
    child.wait_with_output().unwrap()
}

fn report(data: &[u8]) -> Value {
    let output = analyze(data, DEFAULT_LIMIT);
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

fn names(list: &Value, field: &str) -> Vec<String> {
    list.as_array()
        .unwrap()
        .iter()
        .map(|item| item[field].as_str().unwrap().to_string())
        .collect()
}

fn import_bomb(directories: usize, lookups: usize) -> Vec<u8> {
    const HEADERS: usize = 0x400;
    const SECTION: usize = 0x1000;
    const PE_HEADER: usize = 0x80;
    let le = |fields: &[u32]| -> Vec<u8> { fields.iter().flat_map(|f| f.to_le_bytes()).collect() };
    let name = SECTION + 8 * (lookups + 1);
    let directory = name + 8;
    let end = directory + 20 * (directories + 1);
    let size = (end - SECTION).next_multiple_of(0x1000) as u32;

    let mut optional_header = le(&[0x000e_020b, 0, 0, 0, 0x1000, 0x1000]);
    optional_header.extend(le(&[0x4000_0000, 1, 0x1000, 0x200, 6, 0, 6, 0]));
    optional_header.extend(le(&[0x1000_0000, 0x400, 0, 3]));
    optional_header.extend(le(&[
        0x10_0000, 0, 0x1000, 0, 0x10_0000, 0, 0x1000, 0, 0, 16,
    ]));
    let mut data_directories = [0u32; 32];
    data_directories[2] = directory as u32;
    data_directories[3] = 20 * directories as u32;
    optional_header.extend(le(&data_directories));

    let mut file = b"MZ".to_vec();
    file.resize(0x3c, 0);
    file.extend(le(&[PE_HEADER as u32]));
    file.resize(PE_HEADER, 0);
    file.extend(b"PE\0\0");
    file.extend(le(&[0x0001_8664, 0, 0, 0]));
    file.extend(le(&[optional_header.len() as u32 | 0x22 << 16]));
    file.extend(optional_header);
    file.extend(b".idata\0\0");
    file.extend(le(&[size, SECTION as u32, size, HEADERS as u32, 0, 0, 0]));
    file.extend(le(&[0x4000_0040]));
    file.resize(HEADERS, 0);
    file.extend(le(&[1, 0x8000_0000]).repeat(lookups));
    file.extend([0; 8]);
    file.extend(b"k.dll\0\0\0");
    let entry = le(&[SECTION as u32, 0, 0, name as u32, SECTION as u32]);
    file.extend(entry.repeat(directories));
    file.resize(HEADERS + size as usize, 0);
    file
}

#[test]
fn finished_analysis_reports_all_six_passes() {
    let report = report(&fixture("hello_elf"));

    assert_eq!(
        names(&report["passes"], "name"),
        [
            "format",
            "imports",
            "strings",
            "entropy",
            "disassembly",
            "threat"
        ]
    );
    assert_eq!(report["failed_passes"], Value::Array(Vec::new()));
    assert_eq!(report["format"], "ELF");
    assert_eq!(report["risk_level"], "BENIGN");
}

#[test]
fn incomplete_analysis_names_the_failed_passes_and_has_no_risk_level() {
    let mut truncated = fixture("hello_elf");
    truncated.truncate(0x50);
    let report = report(&truncated);

    assert_eq!(names(&report["passes"], "name"), ["strings", "threat"]);
    assert_eq!(
        names(&report["failed_passes"], "pass"),
        ["format", "imports", "entropy", "disassembly"]
    );
    assert!(
        names(&report["failed_passes"], "error")
            .iter()
            .all(|error| !error.is_empty())
    );
    assert_eq!(report["risk_level"], Value::Null);
}

#[test]
fn import_table_of_ordinary_size_is_within_the_limit() {
    let report = report(&import_bomb(10, 10));

    assert_eq!(report["failed_passes"], Value::Array(Vec::new()));
    assert_eq!(
        report["passes"][1]["result"]["statistics"]["total_imports"],
        100
    );
}

#[test]
#[cfg(target_os = "linux")]
fn worker_is_confined_before_the_file_arrives() {
    use std::time::{Duration, Instant};

    const PATIENCE: Duration = Duration::from_secs(10);
    const FIRST_TO_BE_KILLED: &str = "1000";
    let mut worker = start(DEFAULT_LIMIT);
    let process = format!("/proc/{}", worker.id());
    let is_confined = || {
        let oom_score = std::fs::read_to_string(format!("{process}/oom_score_adj")).unwrap();
        let limits = std::fs::read_to_string(format!("{process}/limits")).unwrap();
        let memory = limits.lines().find(|l| l.starts_with("Max data size"));
        oom_score.trim() == FIRST_TO_BE_KILLED && memory.unwrap().contains(DEFAULT_LIMIT)
    };

    let started = Instant::now();
    while !is_confined() && started.elapsed() < PATIENCE {
        std::thread::yield_now();
    }
    let was_confined = is_confined();
    worker.kill().unwrap();
    worker.wait().unwrap();
    assert!(was_confined);
}

#[test]
#[cfg(target_os = "linux")]
fn analysis_that_needs_too_much_memory_is_stopped() {
    const LOW_LIMIT: &str = "67108864";
    let output = analyze(&import_bomb(25_000, 60_000), LOW_LIMIT);

    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("memory allocation"),
        "{output:?}"
    );
}
