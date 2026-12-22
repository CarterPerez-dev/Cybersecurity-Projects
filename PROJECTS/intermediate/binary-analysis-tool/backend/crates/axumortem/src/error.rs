// ©AngelaMos | 2026
// error.rs
//
// API error types and HTTP response mapping
//
// ApiError enumerates six error variants: NoFile (400),
// FileTooLarge (400), InvalidBinary (400),
// AnalysisFailed (500), NotFound (404), and Internal
// (500). Each variant maps to a JSON response body with
// an error code string and human-readable message via the
// IntoResponse implementation. From impls convert
// sqlx::Error, serde_json::Error, and
// tokio::task::JoinError into Internal variants.
//
// Connects to:
//   routes/upload.rs   - returned from upload handler
//   routes/analysis.rs - returned from analysis lookup

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Serialize;

#[derive(Serialize)]
struct ErrorBody {
    error: ErrorDetail,
}

#[derive(Serialize)]
struct ErrorDetail {
    code: &'static str,
    message: String,
}

#[allow(dead_code)]
pub enum ApiError {
    NoFile,
    FileTooLarge { max_bytes: usize },
    InvalidBinary { reason: String },
    AnalysisFailed { reason: String },
    NotFound { resource: String },
    Internal { reason: String },
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        Self::Internal {
            reason: e.to_string(),
        }
    }
}

impl From<serde_json::Error> for ApiError {
    fn from(e: serde_json::Error) -> Self {
        Self::Internal {
            reason: e.to_string(),
        }
    }
}

impl From<tokio::task::JoinError> for ApiError {
    fn from(e: tokio::task::JoinError) -> Self {
        Self::Internal {
            reason: e.to_string(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code, message) = match self {
            Self::NoFile => (
                StatusCode::BAD_REQUEST,
                "NO_FILE",
                "No file was provided in the upload".to_string(),
            ),
            Self::FileTooLarge { max_bytes } => (
                StatusCode::BAD_REQUEST,
                "FILE_TOO_LARGE",
                format!("File exceeds maximum allowed size of {} bytes", max_bytes),
            ),
            Self::InvalidBinary { reason } => (StatusCode::BAD_REQUEST, "INVALID_BINARY", reason),
            Self::AnalysisFailed { reason } => {
                (StatusCode::INTERNAL_SERVER_ERROR, "ANALYSIS_FAILED", reason)
            }
            Self::NotFound { resource } => (
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                format!("{resource} not found"),
            ),
            Self::Internal { reason } => (StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL", reason),
        };

        (
            status,
            Json(ErrorBody {
                error: ErrorDetail { code, message },
            }),
        )
            .into_response()
    }
}

#[cfg(test)]
mod tests {
    use axum::body::to_bytes;

    use super::*;

    async fn render(error: ApiError) -> (StatusCode, serde_json::Value) {
        let response = error.into_response();
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body is readable");
        (status, serde_json::from_slice(&body).expect("body is JSON"))
    }

    #[tokio::test]
    async fn every_variant_maps_to_its_status_and_code() {
        let reason = || "detail".to_string();
        let cases = [
            (ApiError::NoFile, StatusCode::BAD_REQUEST, "NO_FILE"),
            (
                ApiError::FileTooLarge { max_bytes: 1 },
                StatusCode::BAD_REQUEST,
                "FILE_TOO_LARGE",
            ),
            (
                ApiError::InvalidBinary { reason: reason() },
                StatusCode::BAD_REQUEST,
                "INVALID_BINARY",
            ),
            (
                ApiError::AnalysisFailed { reason: reason() },
                StatusCode::INTERNAL_SERVER_ERROR,
                "ANALYSIS_FAILED",
            ),
            (
                ApiError::NotFound {
                    resource: "Analysis".to_string(),
                },
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
            ),
            (
                ApiError::Internal { reason: reason() },
                StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL",
            ),
        ];

        for (error, status, code) in cases {
            let (got_status, body) = render(error).await;
            assert_eq!(got_status, status, "{code}");
            assert_eq!(body["error"]["code"], code);
            assert!(
                body["error"]["message"]
                    .as_str()
                    .is_some_and(|message| !message.is_empty()),
                "{code} has no message"
            );
        }
    }
}
