//! Error types for Veyra.

use std::path::PathBuf;

/// Result alias used throughout Veyra.
pub type Result<T> = std::result::Result<T, VeyraError>;

/// All errors that can occur in Veyra operations.
///
/// The variants mirror the error classes defined in the specification
/// (`package-format.md` Section 11 and `execution.md` Section 8).
#[derive(Debug, thiserror::Error)]
pub enum VeyraError {
    #[error("invalid zstandard stream: {0}")]
    InvalidCompression(String),

    #[error("invalid tar archive: {0}")]
    InvalidArchive(String),

    #[error("missing required entry: {0}")]
    MissingEntry(String),

    #[error("unsupported schema: {0}")]
    UnsupportedSchema(String),

    #[error("package kind mismatch: {0}")]
    KindMismatch(String),

    #[error("checksum mismatch for {path}: expected {expected}, got {actual}")]
    ChecksumMismatch {
        path: String,
        expected: String,
        actual: String,
    },

    #[error("unexpected file in package: {0}")]
    UnexpectedFile(String),

    #[error("signature invalid: {0}")]
    SignatureInvalid(String),

    #[error("unsafe entry in package: {0}")]
    UnsafeEntry(String),

    #[error("validation failed: {0}")]
    Validation(String),

    #[error("application not found: {0}")]
    AppNotFound(String),

    #[error("integrity error: {0}")]
    IntegrityError(String),

    #[error("runtime error: {0}")]
    RuntimeError(String),

    #[error("execution mode unsupported: {0}")]
    ModeUnsupported(String),

    #[error("sandbox unavailable: {0}")]
    SandboxUnavailable(String),

    #[error("permission denied: {0}")]
    PermissionDenied(String),

    #[error("host integration error: {0}")]
    HostIntegrationError(String),

    #[error("io error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("json error: {0}")]
    Json(String),

    #[error("{0}")]
    Other(String),
}

impl VeyraError {
    /// A short machine-readable error class name.
    pub fn class(&self) -> &'static str {
        match self {
            VeyraError::InvalidCompression(_) => "InvalidCompression",
            VeyraError::InvalidArchive(_) => "InvalidArchive",
            VeyraError::MissingEntry(_) => "MissingEntry",
            VeyraError::UnsupportedSchema(_) => "UnsupportedSchema",
            VeyraError::KindMismatch(_) => "KindMismatch",
            VeyraError::ChecksumMismatch { .. } => "ChecksumMismatch",
            VeyraError::UnexpectedFile(_) => "UnexpectedFile",
            VeyraError::SignatureInvalid(_) => "SignatureInvalid",
            VeyraError::UnsafeEntry(_) => "UnsafeEntry",
            VeyraError::Validation(_) => "Validation",
            VeyraError::AppNotFound(_) => "AppNotFound",
            VeyraError::IntegrityError(_) => "IntegrityError",
            VeyraError::RuntimeError(_) => "RuntimeError",
            VeyraError::ModeUnsupported(_) => "ModeUnsupported",
            VeyraError::SandboxUnavailable(_) => "SandboxUnavailable",
            VeyraError::PermissionDenied(_) => "PermissionDenied",
            VeyraError::HostIntegrationError(_) => "HostIntegrationError",
            VeyraError::Io { .. } => "Io",
            VeyraError::Json(_) => "Json",
            VeyraError::Other(_) => "Other",
        }
    }
}

impl From<std::io::Error> for VeyraError {
    fn from(source: std::io::Error) -> Self {
        VeyraError::Io {
            path: PathBuf::new(),
            source,
        }
    }
}

impl From<serde_json::Error> for VeyraError {
    fn from(err: serde_json::Error) -> Self {
        VeyraError::Json(err.to_string())
    }
}

/// Helper to attach a path to an io error.
pub trait IoContext<T> {
    fn with_path(self, path: impl Into<PathBuf>) -> Result<T>;
}

impl<T> IoContext<T> for std::io::Result<T> {
    fn with_path(self, path: impl Into<PathBuf>) -> Result<T> {
        self.map_err(|source| VeyraError::Io {
            path: path.into(),
            source,
        })
    }
}
