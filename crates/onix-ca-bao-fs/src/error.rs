//! Structured fail-closed error type for `onix-ca-bao-fs`.

use std::fmt;

use onix_ca_bao_core::BaoCoreError;

/// Structured error returned by host-side `onix-ca-bao-fs` operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BaoFsError {
    /// Host wall clock precedes `UNIX_EPOCH` (`1970-01-01T00:00:00Z`).
    ClockBeforeUnixEpoch,
    /// Host wall clock or test clock exceeds [`onix_ca_bao_core::MAX_SANE_UNIX_EPOCH_SECS`].
    ClockOutOfRange {
        /// Observed UNIX epoch seconds.
        epoch_secs: u64,
        /// Maximum permitted UNIX epoch seconds.
        max_epoch_secs: u64,
    },
    /// Operating system CSPRNG failed while generating cryptographic randomness.
    CsprngUnavailable(String),
    /// A filesystem path or filename violated symlink, traversal, or control-character rules.
    UnsafePath(String),
    /// Required filesystem entry was not found.
    NotFound(String),
    /// Atomic create-new operation encountered an already-existing entry (`EEXIST`).
    AlreadyExists(String),
    /// Directory or file permissions, ownership, or file type violated private store invariants.
    PermissionDenied(String),
    /// File size exceeded the caller's bounded read limit.
    SizeExceeded {
        /// Observed size in bytes.
        actual: u64,
        /// Maximum permitted bytes.
        max: u64,
    },
    /// Deterministic fault injection halted execution at syscall `op_index`.
    CrashInjected {
        /// 1-based mutating syscall sequence number where the crash occurred.
        op_index: usize,
        /// Human-readable description of the interrupted syscall.
        op_name: String,
    },
    /// Underlying filesystem I/O failure.
    Io(String),
    /// Wrapped error from `onix-ca-bao-core`.
    Core(BaoCoreError),
}

impl From<BaoCoreError> for BaoFsError {
    fn from(err: BaoCoreError) -> Self {
        Self::Core(err)
    }
}

impl fmt::Display for BaoFsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ClockBeforeUnixEpoch => {
                f.write_str("host UTC clock precedes UNIX_EPOCH (1970-01-01T00:00:00Z)")
            }
            Self::ClockOutOfRange {
                epoch_secs,
                max_epoch_secs,
            } => write!(
                f,
                "UTC clock value {epoch_secs} exceeds maximum sane UNIX epoch seconds ({max_epoch_secs})"
            ),
            Self::CsprngUnavailable(reason) => write!(f, "OS CSPRNG unavailable: {reason}"),
            Self::UnsafePath(reason) => write!(f, "unsafe filesystem path: {reason}"),
            Self::NotFound(reason) => write!(f, "filesystem entry not found: {reason}"),
            Self::AlreadyExists(reason) => write!(f, "filesystem entry already exists: {reason}"),
            Self::PermissionDenied(reason) => {
                write!(f, "filesystem permission invariant violated: {reason}")
            }
            Self::SizeExceeded { actual, max } => {
                write!(f, "file size {actual} exceeds bounded limit of {max} bytes")
            }
            Self::CrashInjected { op_index, op_name } => {
                write!(f, "deterministic crash injected at op #{op_index} ({op_name})")
            }
            Self::Io(reason) => write!(f, "filesystem I/O failed: {reason}"),
            Self::Core(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl std::error::Error for BaoFsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Core(err) => Some(err),
            _ => None,
        }
    }
}
