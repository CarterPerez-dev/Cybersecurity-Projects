// ©AngelaMos | 2026
// worker.rs
//
// Runs each analysis in a process of its own
//
// The parsers trust the counts and offsets in the file, so a
// crafted upload can make them allocate without end, overflow
// the stack, or loop for hours. A thread that does this
// cannot be stopped and takes the server down with it, while
// a process can simply be killed. analyze() starts this
// binary again with COMMAND as its first argument, and
// supervise() writes the upload to its standard input and
// reads a Report from its standard output. run() is the
// other end, which logs to standard error. The child gets no
// environment besides RUST_LOG, so the database password
// stays out of the process that handles hostile input, and
// it dies with the request that started it. confine() limits
// its memory, and makes it the one the kernel kills if the
// container runs out. A crash must not reach the core dump
// handler of the host, which can hold it up for many
// seconds. Only Linux has these limits.
//
// Report carries each pass result as JSON text that goes to
// the database unparsed. PASS_NAME_MAP renames "disasm" to
// "disassembly" for the API. PostgreSQL needs about six
// times the size of a result to store it, and the server
// keeps two copies of a whole analysis to send it. A result
// above MAX_RESULT_BYTES therefore counts as failed. So do
// the largest ones when all of them together are above
// MAX_ANALYSIS_BYTES, because a file must not be able to
// push out its own verdict, which is small.
//
// Connects to:
//   main.rs          - dispatches to run()
//   routes/upload.rs - analyze()
//   db/models.rs     - FailedPass
//   db/queries.rs    - PassResult
//   error.rs         - ApiError

use std::io::{Read, Write};
use std::process::Stdio;

use anyhow::Context;
use axum::body::Bytes;
use axumortem_engine::AnalysisEngine;
use axumortem_engine::context::AnalysisContext;
use axumortem_engine::pass::PassReport;
use axumortem_engine::types::RiskLevel;
use serde::{Deserialize, Serialize};
use serde_json::value::{RawValue, to_raw_value};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::error::ApiError;

pub const COMMAND: &str = "analyze-upload";

const LOG_VARIABLE: &str = "RUST_LOG";
const SAMPLE_NAME: &str = "upload";
const MAX_RESULT_BYTES: usize = 16_777_216;
const MAX_ANALYSIS_BYTES: usize = 33_554_432;
const PASS_NAME_MAP: &[(&str, &str)] = &[("disasm", "disassembly")];

#[derive(Debug, Serialize, Deserialize)]
pub struct Report {
    pub format: String,
    pub architecture: String,
    pub entry_point: Option<String>,
    pub threat_score: Option<i32>,
    pub risk_level: Option<String>,
    pub passes: Vec<PassResult>,
    pub failed_passes: Vec<FailedPass>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PassResult {
    pub name: String,
    pub result: Box<RawValue>,
    pub duration_ms: i32,
}

impl PassResult {
    fn size(&self) -> usize {
        self.result.get().len()
    }

    fn into_failed(self) -> FailedPass {
        FailedPass {
            error: format!("result too large to store ({} bytes)", self.size()),
            pass: self.name,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct FailedPass {
    pub pass: String,
    pub error: String,
}

pub async fn analyze(memory_limit: u64, data: Bytes) -> Result<Report, ApiError> {
    let mut worker = Command::new(std::env::current_exe()?);
    worker.arg(COMMAND).arg(memory_limit.to_string());
    supervise(worker, data).await
}

async fn supervise(mut worker: Command, data: Bytes) -> Result<Report, ApiError> {
    let mut child = worker
        .env_clear()
        .envs(std::env::var_os(LOG_VARIABLE).map(|filter| (LOG_VARIABLE, filter)))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;

    let input = child.stdin.take();
    let feed = async move {
        if let Some(mut input) = input {
            let _ = input.write_all(&data).await;
        }
    };
    let ((), output) = tokio::join!(feed, child.wait_with_output());
    let output = output?;

    if !output.status.success() {
        tracing::warn!(status = %output.status, "analysis process stopped early");
        return Err(ApiError::AnalysisFailed {
            reason: "The analysis of this file ran out of memory or crashed".to_string(),
        });
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}

pub fn run(memory_limit: Option<String>) -> anyhow::Result<()> {
    let memory_limit = memory_limit
        .context("missing memory limit")?
        .parse()
        .context("invalid memory limit")?;
    confine(memory_limit).context("failed to confine the analysis process")?;

    let mut data = Vec::new();
    std::io::stdin().lock().read_to_end(&mut data)?;
    let (ctx, report) = AnalysisEngine::new()?.analyze(&data, SAMPLE_NAME);
    drop(data);

    let mut output = std::io::stdout().lock();
    serde_json::to_writer(&mut output, &Report::new(&ctx, &report)?)?;
    output.flush()?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn confine(memory_limit: u64) -> std::io::Result<()> {
    use rustix::process::{DumpableBehavior, Resource, Rlimit, set_dumpable_behavior, setrlimit};

    const OOM_SCORE_FILE: &str = "/proc/self/oom_score_adj";
    const KILL_THIS_FIRST: &str = "1000";

    let memory = Rlimit {
        current: Some(memory_limit),
        maximum: Some(memory_limit),
    };
    std::fs::write(OOM_SCORE_FILE, KILL_THIS_FIRST)?;
    setrlimit(Resource::Data, memory)?;
    set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn confine(_memory_limit: u64) -> std::io::Result<()> {
    tracing::warn!("analysis memory is only limited on Linux");
    Ok(())
}

impl Report {
    fn new(ctx: &AnalysisContext, report: &PassReport) -> Result<Self, serde_json::Error> {
        let format = ctx.format_result.as_ref();
        let threat = ctx.threat_result.as_ref();
        let mut passes: Vec<PassResult> = Vec::new();
        let mut failed_passes = Vec::new();

        for outcome in &report.outcomes {
            let result = match outcome.name {
                "format" => ctx.format_result.as_ref().map(to_raw_value),
                "imports" => ctx.import_result.as_ref().map(to_raw_value),
                "strings" => ctx.string_result.as_ref().map(to_raw_value),
                "entropy" => ctx.entropy_result.as_ref().map(to_raw_value),
                "disasm" => ctx.disassembly_result.as_ref().map(to_raw_value),
                "threat" => ctx.threat_result.as_ref().map(to_raw_value),
                _ => None,
            }
            .transpose()?;
            let name = api_name(outcome.name).to_string();

            let Some(result) = result else {
                failed_passes.push(FailedPass {
                    pass: name,
                    error: outcome.error_message.clone().unwrap_or_default(),
                });
                continue;
            };
            let pass = PassResult {
                name,
                result,
                duration_ms: outcome.duration_ms as i32,
            };
            if pass.size() <= MAX_RESULT_BYTES {
                passes.push(pass);
            } else {
                failed_passes.push(pass.into_failed());
            }
        }

        while passes.iter().map(PassResult::size).sum::<usize>() > MAX_ANALYSIS_BYTES
            && let Some(largest) = (0..passes.len()).max_by_key(|&index| passes[index].size())
        {
            failed_passes.push(passes.remove(largest).into_failed());
        }

        Ok(Self {
            format: format.map(|f| f.format.to_string()).unwrap_or_default(),
            architecture: format
                .map(|f| f.architecture.to_string())
                .unwrap_or_default(),
            entry_point: format.map(|f| format!("{:#x}", f.entry_point)),
            threat_score: threat.map(|t| t.total_score as i32),
            risk_level: threat
                .filter(|t| t.risk_level != RiskLevel::Unknown)
                .map(|t| t.risk_level.to_string()),
            passes,
            failed_passes,
        })
    }
}

fn api_name(engine_name: &str) -> &str {
    PASS_NAME_MAP
        .iter()
        .find(|(from, _)| *from == engine_name)
        .map_or(engine_name, |&(_, to)| to)
}

#[cfg(all(test, unix))]
mod tests {
    use std::time::Duration;

    use tokio::io::AsyncReadExt;
    use tokio::net::unix::pipe::Receiver;

    use super::*;

    const HELLO_ELF: &[u8] = include_bytes!("../../axumortem-engine/tests/fixtures/hello_elf");
    const PATIENCE: Duration = Duration::from_secs(10);

    fn shell(script: &str) -> Command {
        let mut worker = Command::new("/bin/sh");
        worker.args(["-c", script]);
        worker
    }

    #[tokio::test]
    async fn worker_gets_the_file_and_no_variable_of_the_server() {
        const REPORT_ITS_INPUT: &str = r#"
            printf '{"format":"%s","architecture":"%s","passes":[],"failed_passes":[]}' \
                "$(cat)" "${DATABASE_URL-unknown}""#;
        let mut worker = shell(REPORT_ITS_INPUT);
        worker.env("DATABASE_URL", "postgres://user:password@host/name");
        let upload = Bytes::from_static(b"content of the file");
        let report = supervise(worker, upload).await.unwrap();

        assert_eq!(report.format, "content of the file");
        assert_eq!(report.architecture, "unknown");
    }

    #[tokio::test]
    async fn worker_that_dies_is_a_failed_analysis() {
        for death in ["exit 1", "kill -KILL $$"] {
            let report = supervise(shell(death), Bytes::from_static(b"file")).await;
            assert!(
                matches!(report, Err(ApiError::AnalysisFailed { .. })),
                "{death}: {report:?}"
            );
        }
    }

    #[tokio::test]
    async fn worker_does_not_outlive_the_request_that_started_it() {
        const STARTED: &[u8] = b"started\n";
        let (reader, writer) = std::io::pipe().unwrap();
        let mut held_by_the_worker = Receiver::from_owned_fd(reader.into()).unwrap();
        let mut worker = shell("echo started >&2; exec sleep 60");
        worker.stderr(writer);
        let request = tokio::spawn(supervise(worker, Bytes::new()));
        let mut message = [0; STARTED.len()];
        held_by_the_worker.read_exact(&mut message).await.unwrap();
        assert_eq!(message, STARTED);

        request.abort();
        let end = tokio::time::timeout(PATIENCE, held_by_the_worker.read_u8()).await;
        assert!(end.expect("the worker is gone").is_err());
    }

    fn names(report: &Report) -> (Vec<&str>, Vec<&str>) {
        (
            report.passes.iter().map(|p| p.name.as_str()).collect(),
            report
                .failed_passes
                .iter()
                .map(|p| p.pass.as_str())
                .collect(),
        )
    }

    #[test]
    fn result_above_the_limit_is_a_failed_pass() {
        let (mut ctx, outcomes) = AnalysisEngine::new()
            .unwrap()
            .analyze(HELLO_ELF, SAMPLE_NAME);
        ctx.entropy_result.as_mut().unwrap().packer_name = Some("x".repeat(MAX_RESULT_BYTES));
        let report = Report::new(&ctx, &outcomes).unwrap();

        assert_eq!(
            names(&report),
            (
                vec!["format", "imports", "strings", "disassembly", "threat"],
                vec!["entropy"]
            )
        );
        assert!(report.failed_passes[0].error.contains("too large"));
        assert_eq!(report.risk_level.as_deref(), Some("BENIGN"));
    }

    #[test]
    fn largest_results_make_room_until_the_others_fit() {
        const MEBIBYTE: usize = 1 << 20;
        let (mut ctx, outcomes) = AnalysisEngine::new()
            .unwrap()
            .analyze(HELLO_ELF, SAMPLE_NAME);
        ctx.import_result.as_mut().unwrap().libraries = vec!["x".repeat(14 * MEBIBYTE)];
        ctx.string_result.as_mut().unwrap().strings[0].value = "x".repeat(8 * MEBIBYTE);
        ctx.entropy_result.as_mut().unwrap().packer_name = Some("x".repeat(12 * MEBIBYTE));
        let report = Report::new(&ctx, &outcomes).unwrap();

        assert_eq!(
            names(&report),
            (
                vec!["format", "strings", "entropy", "disassembly", "threat"],
                vec!["imports"]
            )
        );
    }
}
