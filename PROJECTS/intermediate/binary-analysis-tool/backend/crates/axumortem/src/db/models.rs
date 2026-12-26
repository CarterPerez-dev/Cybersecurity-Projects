// ©AngelaMos | 2026
// models.rs
//
// Database row and input structs
//
// AnalysisRow maps to the analyses table with UUID id,
// sha256 hash, file_size, format, architecture, entry_point
// in the hexadecimal form of the engine, threat_score,
// risk_level, slug, created_at timestamp, the list of
// failed_passes, and the engine_version that made the
// analysis. PassResultRow maps to the pass_results table
// with analysis_id foreign key, pass_name, JSON result blob,
// and duration_ms. The blob stays JSON text on its way
// through the server. NewAnalysis is the input struct for
// insert operations without the fields that the server or
// the database adds.
//
// Connects to:
//   db/queries.rs      - used by insert and select queries
//   routes/upload.rs   - NewAnalysis built from a Report
//   routes/analysis.rs - AnalysisRow returned to client
//   worker.rs          - FailedPass

use chrono::{DateTime, Utc};
use serde_json::value::RawValue;
use sqlx::FromRow;
use sqlx::types::Json;
use uuid::Uuid;

use crate::worker::FailedPass;

#[derive(FromRow)]
pub struct AnalysisRow {
    pub id: Uuid,
    pub sha256: String,
    pub file_size: i64,
    pub format: String,
    pub architecture: String,
    pub entry_point: Option<String>,
    pub threat_score: Option<i32>,
    pub risk_level: Option<String>,
    pub slug: String,
    pub created_at: DateTime<Utc>,
    pub failed_passes: Json<Vec<FailedPass>>,
    pub engine_version: i32,
}

#[derive(FromRow)]
#[allow(dead_code)]
pub struct PassResultRow {
    pub id: Uuid,
    pub analysis_id: Uuid,
    pub pass_name: String,
    pub result: Json<Box<RawValue>>,
    pub duration_ms: Option<i32>,
}

pub struct NewAnalysis {
    pub sha256: String,
    pub file_size: i64,
    pub format: String,
    pub architecture: String,
    pub entry_point: Option<String>,
    pub threat_score: Option<i32>,
    pub risk_level: Option<String>,
    pub failed_passes: Json<Vec<FailedPass>>,
}

#[cfg(test)]
impl NewAnalysis {
    pub fn for_test(sha256: &str, threat_score: i32) -> Self {
        Self {
            sha256: sha256.into(),
            file_size: 15_832,
            format: "ELF".into(),
            architecture: "x86_64".into(),
            entry_point: None,
            threat_score: Some(threat_score),
            risk_level: Some("BENIGN".into()),
            failed_passes: Vec::new().into(),
        }
    }
}
