// ©AngelaMos | 2026
// error.rs
//
// API error types and HTTP response mapping
//
// ApiError enumerates eight error variants: NoFile (400),
// FileTooLarge (413), InvalidRequest (400), InvalidBinary
// (400), AnalysisFailed (500), NotFound (404), Internal
// (500), and Unavailable (503). Each variant maps to a JSON
// response body with an error code string and human-readable
// message via the IntoResponse implementation. From impls
// convert serde_json::Error and std::io::Error into Internal
// variants. A sqlx::Error is Unavailable when the database
// is gone, hangs, or takes nothing now, and Internal when a
// query is wrong. The reason of these two only goes to the
// log, because it can name tables, files, and hosts of the
// server.
//
// Connects to:
//   routes/upload.rs   - returned from upload handler
//   routes/analysis.rs - returned from analysis lookup
//   worker.rs          - returned when an analysis dies

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Serialize;

const INTERNAL_MESSAGE: &str = "Something went wrong on the server. Please try again later.";
const UNAVAILABLE_MESSAGE: &str =
    "The database does not answer right now. Please try again in a moment.";

const CONNECTION_EXCEPTION: &str = "08";
const INSUFFICIENT_RESOURCES: &str = "53";
const SHUTDOWN: &str = "57P";
const OUTAGES: [&str; 3] = [CONNECTION_EXCEPTION, INSUFFICIENT_RESOURCES, SHUTDOWN];

#[derive(Serialize)]
struct ErrorBody {
    error: ErrorDetail,
}

#[derive(Serialize)]
struct ErrorDetail {
    code: &'static str,
    message: String,
}

#[derive(Debug)]
pub enum ApiError {
    NoFile,
    FileTooLarge { max_bytes: usize },
    InvalidRequest { reason: String },
    InvalidBinary { reason: String },
    AnalysisFailed { reason: String },
    NotFound { resource: String },
    Internal { reason: String },
    Unavailable { reason: String },
}

fn is_outage(error: &sqlx::Error) -> bool {
    match error {
        sqlx::Error::Io(_) | sqlx::Error::PoolTimedOut | sqlx::Error::PoolClosed => true,
        sqlx::Error::Database(answer) => answer
            .code()
            .is_some_and(|code| OUTAGES.iter().any(|class| code.starts_with(class))),
        _ => false,
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        let reason = e.to_string();
        if is_outage(&e) {
            Self::Unavailable { reason }
        } else {
            Self::Internal { reason }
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

impl From<std::io::Error> for ApiError {
    fn from(e: std::io::Error) -> Self {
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
                StatusCode::PAYLOAD_TOO_LARGE,
                "FILE_TOO_LARGE",
                format!("The upload is larger than the limit of {max_bytes} bytes"),
            ),
            Self::InvalidRequest { reason } => (StatusCode::BAD_REQUEST, "INVALID_REQUEST", reason),
            Self::InvalidBinary { reason } => (StatusCode::BAD_REQUEST, "INVALID_BINARY", reason),
            Self::AnalysisFailed { reason } => {
                (StatusCode::INTERNAL_SERVER_ERROR, "ANALYSIS_FAILED", reason)
            }
            Self::NotFound { resource } => (
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                format!("{resource} not found"),
            ),
            Self::Internal { reason } => {
                tracing::error!(%reason, "request failed");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "INTERNAL",
                    INTERNAL_MESSAGE.to_string(),
                )
            }
            Self::Unavailable { reason } => {
                tracing::error!(%reason, "the database does not answer");
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "UNAVAILABLE",
                    UNAVAILABLE_MESSAGE.to_string(),
                )
            }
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
                StatusCode::PAYLOAD_TOO_LARGE,
                "FILE_TOO_LARGE",
            ),
            (
                ApiError::InvalidRequest { reason: reason() },
                StatusCode::BAD_REQUEST,
                "INVALID_REQUEST",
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
            (
                ApiError::Unavailable { reason: reason() },
                StatusCode::SERVICE_UNAVAILABLE,
                "UNAVAILABLE",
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

    #[tokio::test]
    async fn the_client_does_not_learn_what_broke_in_the_server() {
        const REASON: &str = "duplicate key value violates unique constraint";
        let reason = || REASON.to_string();
        for error in [
            ApiError::Internal { reason: reason() },
            ApiError::Unavailable { reason: reason() },
        ] {
            let (_, body) = render(error).await;

            assert!(!body.to_string().contains(REASON), "{body}");
        }
    }

    #[derive(Debug)]
    struct Refusal(&'static str);

    impl std::fmt::Display for Refusal {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.0)
        }
    }

    impl std::error::Error for Refusal {}

    impl sqlx::error::DatabaseError for Refusal {
        fn message(&self) -> &str {
            self.0
        }

        fn code(&self) -> Option<std::borrow::Cow<'_, str>> {
            Some(self.0.into())
        }

        fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
            self
        }

        fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
            self
        }

        fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
            self
        }

        fn kind(&self) -> sqlx::error::ErrorKind {
            sqlx::error::ErrorKind::Other
        }
    }

    #[test]
    fn an_outage_of_the_database_is_told_from_a_wrong_query() {
        const CONNECTION_LOST: &str = "08006";
        const TOO_MANY_CONNECTIONS: &str = "53300";
        const STARTING_UP: &str = "57P03";
        const UNDEFINED_COLUMN: &str = "42703";
        const QUERY_CANCELED: &str = "57014";
        let answer = |code| sqlx::Error::Database(Box::new(Refusal(code)));

        for error in [
            sqlx::Error::PoolTimedOut,
            sqlx::Error::PoolClosed,
            sqlx::Error::Io(std::io::ErrorKind::ConnectionRefused.into()),
            answer(CONNECTION_LOST),
            answer(TOO_MANY_CONNECTIONS),
            answer(STARTING_UP),
        ] {
            let error = ApiError::from(error);
            assert!(matches!(error, ApiError::Unavailable { .. }), "{error:?}");
        }
        for error in [
            sqlx::Error::RowNotFound,
            answer(UNDEFINED_COLUMN),
            answer(QUERY_CANCELED),
        ] {
            let error = ApiError::from(error);
            assert!(matches!(error, ApiError::Internal { .. }), "{error:?}");
        }
    }
}
