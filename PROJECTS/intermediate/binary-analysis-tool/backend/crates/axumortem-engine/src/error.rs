// ©AngelaMos | 2026
// error.rs
//
// Engine error type hierarchy
//
// EngineError is a thiserror enum covering all failure modes
// in the analysis pipeline: InvalidBinary for unparseable
// input, UnsupportedFormat for a file that is no ELF, PE, or
// Mach-O, MissingDependency when a pass requires results from
// an earlier pass that failed, PassPanicked for a pass that
// unwound instead of returning, and Yara for rule loading,
// compilation, or scan failures. UnsupportedArchitecture,
// PassFailed, and Io exist as well, but outside the tests no
// code returns them. The From<std::io::Error> impl enables
// transparent propagation with the ? operator.

#[derive(thiserror::Error, Debug)]
pub enum EngineError {
    #[error("invalid binary: {reason}")]
    InvalidBinary { reason: String },

    #[error("unsupported format: {format}")]
    UnsupportedFormat { format: String },

    #[error("unsupported architecture: {arch}")]
    UnsupportedArchitecture { arch: String },

    #[error("pass '{pass}' missing dependency: {dependency}")]
    MissingDependency { pass: String, dependency: String },

    #[error("pass '{pass}' failed")]
    PassFailed {
        pass: &'static str,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    #[error("pass '{pass}' panicked: {reason}")]
    PassPanicked { pass: &'static str, reason: String },

    #[error("yara error: {0}")]
    Yara(String),

    #[error(transparent)]
    Io(#[from] std::io::Error),
}
