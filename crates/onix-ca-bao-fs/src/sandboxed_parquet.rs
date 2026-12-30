//! Shared IPC framing and hardened OS-isolated subprocess runner for untrusted Parquet parsing.
//!
//! Spawns a dedicated worker binary under hard OS resource caps (`RLIMIT_AS`, `RLIMIT_CPU`,
//! `RLIMIT_NOFILE`, `RLIMIT_CORE = 0` via `prlimit` on Linux), a cleared environment
//! (`env_clear()`), single-threaded allocator/decoder caps (`POLARS_MAX_THREADS=1`,
//! `RAYON_NUM_THREADS=1`, `MALLOC_ARENA_MAX=1`, `RUST_BACKTRACE=0`), bounded length-prefixed
//! `stdin`/`stdout` framing, and a host-side wall-clock timeout that unconditionally kills and
//! reaps the child process on timeout or I/O error.

use std::fmt;
use std::io::{self, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// 4-byte wire magic prefixing host-to-worker request frames (`OBQ1`).
pub const SANDBOX_REQ_MAGIC: &[u8; 4] = b"OBQ1";

/// 4-byte wire magic prefixing worker-to-host response frames (`OBR1`).
pub const SANDBOX_RESP_MAGIC: &[u8; 4] = b"OBR1";

/// Default hard virtual address-space cap (`RLIMIT_AS`) enforced on the sandbox worker (256 MiB).
pub const DEFAULT_SANDBOX_RLIMIT_AS_BYTES: u64 = 256 * 1024 * 1024;

/// Minimum sane `RLIMIT_AS` virtual address-space cap accepted by [`SandboxedParquetLimits`] (16 MiB).
pub const MIN_SANDBOX_RLIMIT_AS_BYTES: u64 = 16 * 1024 * 1024;

/// Default hard CPU time cap (`RLIMIT_CPU`) enforced on the sandbox worker (5 seconds).
pub const DEFAULT_SANDBOX_RLIMIT_CPU_SECS: u64 = 5;

/// Default hard open file-descriptor cap (`RLIMIT_NOFILE`) enforced on the sandbox worker (32).
pub const DEFAULT_SANDBOX_RLIMIT_NOFILE: u64 = 32;

/// Minimum sane `RLIMIT_NOFILE` descriptor cap accepted by [`SandboxedParquetLimits`] (8).
pub const MIN_SANDBOX_RLIMIT_NOFILE: u64 = 8;

/// Default host-side wall-clock timeout before killing and reaping the worker (5,000 ms).
pub const DEFAULT_SANDBOX_WALL_TIMEOUT_MS: u64 = 5_000;

/// Default maximum untrusted Parquet payload length accepted over stdin (64 MiB).
pub const DEFAULT_SANDBOX_MAX_INPUT_BYTES: usize = 64 * 1024 * 1024;

/// Default maximum response frame JSON length read from worker stdout (4 MiB).
pub const DEFAULT_SANDBOX_MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Hard maximum JSON request header length accepted across the sandbox boundary (4 KiB).
pub const MAX_SANDBOX_HEADER_BYTES: usize = 4 * 1024;

/// Hard maximum stderr diagnostic bytes captured from a trapped worker (8 KiB).
pub const MAX_SANDBOX_STDERR_BYTES: usize = 8 * 1024;

/// Opt-in environment flag passed to a worker subprocess ONLY when running explicit self-tests.
pub const SANDBOX_SELF_TEST_ENV: &str = "ONIX_CA_BAO_SANDBOX_ALLOW_SELF_TEST";

const FRAME_PREFIX_BYTES: usize = 8;
const MAX_FRAME_PREALLOC_BYTES: usize = 64 * 1024;
const WAIT_POLL_INTERVAL_MS: u64 = 5;

/// Structured fail-closed error returned by sandboxed Parquet framing and subprocess execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxError {
    /// Caller supplied invalid or out-of-range [`SandboxedParquetLimits`].
    InvalidLimits {
        /// Diagnostic reason explaining which limit failed validation.
        reason: &'static str,
    },
    /// Input or output payload exceeded a configured byte ceiling.
    BudgetExceeded {
        /// Diagnostic reason explaining which budget was exceeded.
        reason: String,
    },
    /// Request or response wire frame violated magic, length, JSON, or trailing-byte invariants.
    InvalidFrame {
        /// Diagnostic reason for frame rejection.
        reason: String,
    },
    /// Worker exited cleanly and returned a structured rejection inside [`SandboxResponse`].
    WorkerRejected {
        /// Structured rejection category.
        kind: SandboxWorkerErrorKind,
        /// Redacted rejection reason.
        reason: String,
    },
    /// Worker crashed, hit `RLIMIT_AS`/`RLIMIT_CPU`, timed out, or could not be sandboxed.
    Trap {
        /// Process exit code, if the worker exited normally with a non-zero code.
        exit_code: Option<i32>,
        /// Terminating Unix signal number (e.g., `SIGABRT`, `SIGKILL`, `SIGXCPU`), if signaled.
        signal: Option<i32>,
        /// `true` iff the host wall-clock deadline expired and forced a kill + reap.
        timed_out: bool,
        /// Redacted diagnostic detail.
        detail: String,
    },
    /// Underlying pipe or framing I/O failure.
    Io(String),
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimits { reason } => write!(f, "invalid sandbox limits: {reason}"),
            Self::BudgetExceeded { reason } => write!(f, "sandbox budget exceeded: {reason}"),
            Self::InvalidFrame { reason } => write!(f, "invalid sandbox IPC frame: {reason}"),
            Self::WorkerRejected { kind, reason } => {
                write!(f, "sandbox worker rejected payload ({kind:?}): {reason}")
            }
            Self::Trap {
                exit_code,
                signal,
                timed_out,
                detail,
            } => write!(
                f,
                "sandbox worker trapped (exit={exit_code:?}, signal={signal:?}, timed_out={timed_out}): {detail}"
            ),
            Self::Io(reason) => write!(f, "sandbox I/O failed: {reason}"),
        }
    }
}

impl std::error::Error for SandboxError {}

/// Schema column summary extracted from a Parquet footer without reading row-group data chunks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParquetColumnSummary {
    /// Column name in the Parquet schema.
    pub name: String,
    /// Canonical logical/Arrow type descriptor string.
    pub logical_type: String,
    /// Whether this column permits null values.
    pub is_nullable: bool,
}

/// Column statistics summary decoded from Parquet row-group footer metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParquetColumnStatsSummary {
    /// Optional null value count.
    pub null_count: Option<i64>,
    /// Optional distinct value count.
    pub distinct_count: Option<i64>,
    /// Optional redacted string representation of the minimum value.
    pub min_value: Option<String>,
    /// Optional redacted string representation of the maximum value.
    pub max_value: Option<String>,
}

/// Per-column byte range and footer statistics within a Parquet row group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParquetColumnChunkSummary {
    /// Dot-delimited column path in the Parquet schema.
    pub column_path: String,
    /// Inclusive starting byte offset of the column chunk inside the Parquet file.
    pub byte_range_start: u64,
    /// Exclusive ending byte offset of the column chunk inside the Parquet file.
    pub byte_range_end: u64,
    /// Compressed byte size declared in footer metadata.
    pub compressed_bytes: u64,
    /// Uncompressed byte size declared in footer metadata.
    pub uncompressed_bytes: u64,
    /// Total values declared in footer metadata.
    pub num_values: i64,
    /// Optional decoded column statistics.
    pub statistics: Option<ParquetColumnStatsSummary>,
}

/// Per-row-group byte range and column metadata extracted from a Parquet footer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParquetRowGroupSummary {
    /// Zero-based row-group index.
    pub row_group_index: usize,
    /// Row count in this row group.
    pub num_rows: usize,
    /// Inclusive starting byte offset covering all columns in this row group.
    pub byte_range_start: u64,
    /// Exclusive ending byte offset covering all columns in this row group.
    pub byte_range_end: u64,
    /// Total compressed byte size across columns in this row group.
    pub compressed_bytes: u64,
    /// Total uncompressed byte size across columns in this row group.
    pub uncompressed_bytes: u64,
    /// Column chunk metadata entries belonging to this row group.
    pub columns: Vec<ParquetColumnChunkSummary>,
}

/// Repo-agnostic Parquet footer summary returned across the sandboxed worker boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParquetFooterSummary {
    /// Total Parquet file size in bytes.
    pub file_size_bytes: u64,
    /// Footer byte length (`metadata_len + 8`).
    pub footer_length_bytes: u64,
    /// Total rows across all row groups.
    pub num_rows: usize,
    /// Schema columns extracted from the footer.
    pub schema: Vec<ParquetColumnSummary>,
    /// Row-group byte ranges and column statistics.
    pub row_groups: Vec<ParquetRowGroupSummary>,
}

/// Resource and I/O caps enforced on every sandboxed Parquet worker subprocess.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxedParquetLimits {
    /// Hard virtual address-space cap (`RLIMIT_AS`) in bytes.
    pub rlimit_as_bytes: u64,
    /// Hard CPU time cap (`RLIMIT_CPU`) in seconds.
    pub rlimit_cpu_secs: u64,
    /// Hard open file-descriptor cap (`RLIMIT_NOFILE`).
    pub rlimit_nofile: u64,
    /// Host wall-clock timeout in milliseconds before the child is killed and reaped.
    pub wall_timeout_ms: u64,
    /// Maximum untrusted Parquet payload length accepted over stdin.
    pub max_input_bytes: usize,
    /// Maximum response JSON byte length accepted from worker stdout.
    pub max_response_bytes: usize,
}

impl Default for SandboxedParquetLimits {
    fn default() -> Self {
        Self {
            rlimit_as_bytes: DEFAULT_SANDBOX_RLIMIT_AS_BYTES,
            rlimit_cpu_secs: DEFAULT_SANDBOX_RLIMIT_CPU_SECS,
            rlimit_nofile: DEFAULT_SANDBOX_RLIMIT_NOFILE,
            wall_timeout_ms: DEFAULT_SANDBOX_WALL_TIMEOUT_MS,
            max_input_bytes: DEFAULT_SANDBOX_MAX_INPUT_BYTES,
            max_response_bytes: DEFAULT_SANDBOX_MAX_RESPONSE_BYTES,
        }
    }
}

impl SandboxedParquetLimits {
    /// Validate that every OS resource and framing bound meets minimum fail-closed thresholds.
    pub fn validate(&self) -> Result<(), SandboxError> {
        if self.rlimit_as_bytes < MIN_SANDBOX_RLIMIT_AS_BYTES {
            return Err(SandboxError::InvalidLimits {
                reason: "rlimit_as_bytes must be at least 16 MiB",
            });
        }
        if self.rlimit_cpu_secs == 0 {
            return Err(SandboxError::InvalidLimits {
                reason: "rlimit_cpu_secs must be >= 1",
            });
        }
        if self.rlimit_nofile < MIN_SANDBOX_RLIMIT_NOFILE {
            return Err(SandboxError::InvalidLimits {
                reason: "rlimit_nofile must be >= 8",
            });
        }
        if self.wall_timeout_ms == 0 {
            return Err(SandboxError::InvalidLimits {
                reason: "wall_timeout_ms must be >= 1",
            });
        }
        if self.max_input_bytes == 0 {
            return Err(SandboxError::InvalidLimits {
                reason: "max_input_bytes must be >= 1",
            });
        }
        if self.max_response_bytes < 64 {
            return Err(SandboxError::InvalidLimits {
                reason: "max_response_bytes must be >= 64",
            });
        }
        Ok(())
    }
}

/// Fault-injection self-test probes executed inside the worker subprocess to verify OS isolation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "probe", rename_all = "snake_case", deny_unknown_fields)]
pub enum SandboxSelfTestMode {
    /// Trigger an intentional panic inside the worker subprocess.
    ForcePanic,
    /// Attempt an allocation of `alloc_bytes` inside the worker to verify `RLIMIT_AS` trapping.
    ForceOom {
        /// Number of bytes the worker should attempt to allocate and touch.
        alloc_bytes: usize,
    },
    /// Sleep for `sleep_ms` inside the worker to verify host wall-clock timeout + child reaping.
    ForceTimeout {
        /// Duration in milliseconds the worker should sleep.
        sleep_ms: u64,
    },
}

impl SandboxSelfTestMode {
    /// Convenience constructor for a 512 MiB OOM self-test probe.
    #[must_use]
    pub const fn force_oom_512_mib() -> Self {
        Self::ForceOom {
            alloc_bytes: 512 * 1024 * 1024,
        }
    }
}

/// Wire command mode transmitted in [`SandboxRequestHeader`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SandboxRequestMode {
    /// Parse and summarize untrusted Parquet bytes from the request payload.
    InspectParquet,
    /// Execute a sandbox isolation self-test probe (only honored when `SANDBOX_SELF_TEST_ENV=1`).
    SelfTest {
        /// Specific fault-injection probe to execute.
        test_mode: SandboxSelfTestMode,
    },
}

/// Bounded length-prefixed JSON header transmitted on stdin ahead of raw Parquet payload bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxRequestHeader {
    /// Requested worker operation mode.
    pub mode: SandboxRequestMode,
    /// Exact byte length of the raw payload immediately following the JSON header.
    pub payload_len: u64,
}

/// Structured rejection category emitted by a worker when validation fails cleanly without trapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxWorkerErrorKind {
    /// Payload failed Parquet container, Thrift, or schema validation.
    InvalidParquet,
    /// Payload exceeded a configured size, row, column, or decompression cap.
    BudgetExceeded,
    /// Underlying Parquet decoder returned a clean error.
    Decoder,
    /// Bao chunk or manifest verification failed.
    Bao,
    /// Worker encountered an I/O error reading/writing IPC streams.
    Io,
    /// Requested operation or feature is unsupported in this worker build.
    Unsupported,
}

/// Length-prefixed JSON response emitted by the sandbox worker on stdout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxResponse {
    /// Populated on success (mutually exclusive with `error_kind`/`error_reason`).
    pub summary: Option<ParquetFooterSummary>,
    /// Populated on clean rejection (must accompany `error_reason`).
    pub error_kind: Option<SandboxWorkerErrorKind>,
    /// Human-readable redacted rejection reason (must accompany `error_kind`).
    pub error_reason: Option<String>,
}

impl SandboxResponse {
    /// Construct a successful [`SandboxResponse`] carrying `summary`.
    #[must_use]
    pub fn ok(summary: ParquetFooterSummary) -> Self {
        Self {
            summary: Some(summary),
            error_kind: None,
            error_reason: None,
        }
    }

    /// Construct a clean rejection [`SandboxResponse`].
    #[must_use]
    pub fn err(kind: SandboxWorkerErrorKind, reason: impl Into<String>) -> Self {
        Self {
            summary: None,
            error_kind: Some(kind),
            error_reason: Some(reason.into()),
        }
    }

    /// Convert this response envelope into `Result<ParquetFooterSummary, SandboxError>`, failing
    /// closed if the envelope is inconsistent (e.g., both `summary` and `error_kind` present or
    /// both missing).
    pub fn into_result(self) -> Result<ParquetFooterSummary, SandboxError> {
        match (self.summary, self.error_kind, self.error_reason) {
            (Some(summary), None, None) => Ok(summary),
            (None, Some(kind), Some(reason)) => Err(SandboxError::WorkerRejected { kind, reason }),
            _ => Err(SandboxError::InvalidFrame {
                reason: String::from("sandbox worker returned inconsistent response envelope"),
            }),
        }
    }
}

/// Write a bounded length-prefixed request frame:
/// `[SANDBOX_REQ_MAGIC (4B)][header_len: u32 LE][header_json][payload]`.
pub fn write_request_frame<W: Write>(
    writer: &mut W,
    header: &SandboxRequestHeader,
    payload: &[u8],
    max_input_bytes: usize,
) -> Result<(), SandboxError> {
    if payload.len() > max_input_bytes {
        return Err(SandboxError::BudgetExceeded {
            reason: format!(
                "sandbox request payload {} bytes exceeds max_input_bytes {max_input_bytes}",
                payload.len()
            ),
        });
    }
    let payload_len_u64 =
        u64::try_from(payload.len()).map_err(|_| SandboxError::BudgetExceeded {
            reason: String::from("sandbox request payload length overflowed u64"),
        })?;
    if header.payload_len != payload_len_u64 {
        return Err(SandboxError::InvalidFrame {
            reason: format!(
                "request header payload_len ({}) does not match actual payload length ({payload_len_u64})",
                header.payload_len
            ),
        });
    }

    let header_bytes = serde_json::to_vec(header).map_err(|err| SandboxError::InvalidFrame {
        reason: format!("failed to serialize sandbox request header: {err}"),
    })?;
    if header_bytes.len() > MAX_SANDBOX_HEADER_BYTES {
        return Err(SandboxError::BudgetExceeded {
            reason: format!(
                "sandbox request header {} bytes exceeds cap {MAX_SANDBOX_HEADER_BYTES}",
                header_bytes.len()
            ),
        });
    }
    let header_len_u32 =
        u32::try_from(header_bytes.len()).map_err(|_| SandboxError::BudgetExceeded {
            reason: String::from("sandbox request header length exceeds u32"),
        })?;

    writer
        .write_all(SANDBOX_REQ_MAGIC)
        .and_then(|()| writer.write_all(&header_len_u32.to_le_bytes()))
        .and_then(|()| writer.write_all(&header_bytes))
        .and_then(|()| writer.write_all(payload))
        .and_then(|()| writer.flush())
        .map_err(|err| SandboxError::Io(format!("failed writing sandbox request frame: {err}")))
}

/// Read and strictly validate a bounded length-prefixed request frame:
/// `[SANDBOX_REQ_MAGIC (4B)][header_len: u32 LE][header_json][payload]`.
///
/// Uses bounded streaming pre-allocation so a truncated frame declaring a large length cannot
/// trigger heap amplification before EOF, and rejects any trailing bytes after `payload`.
pub fn read_request_frame<R: Read>(
    reader: &mut R,
    max_input_bytes: usize,
) -> Result<(SandboxRequestHeader, Vec<u8>), SandboxError> {
    let mut prefix = [0u8; FRAME_PREFIX_BYTES];
    reader
        .read_exact(&mut prefix)
        .map_err(|err| SandboxError::InvalidFrame {
            reason: format!("truncated sandbox request frame prefix: {err}"),
        })?;
    if &prefix[0..4] != SANDBOX_REQ_MAGIC {
        return Err(SandboxError::InvalidFrame {
            reason: String::from("invalid sandbox request frame magic"),
        });
    }
    let header_len = usize::try_from(u32::from_le_bytes([
        prefix[4], prefix[5], prefix[6], prefix[7],
    ]))
    .map_err(|_| SandboxError::InvalidFrame {
        reason: String::from("sandbox request header length exceeds platform usize"),
    })?;
    if header_len == 0 || header_len > MAX_SANDBOX_HEADER_BYTES {
        return Err(SandboxError::BudgetExceeded {
            reason: format!(
                "sandbox request header length {header_len} outside 1..={MAX_SANDBOX_HEADER_BYTES}"
            ),
        });
    }

    let header_bytes = read_exact_bounded(reader, header_len, "sandbox request header")?;
    let header: SandboxRequestHeader =
        serde_json::from_slice(&header_bytes).map_err(|err| SandboxError::InvalidFrame {
            reason: format!("malformed sandbox request header JSON: {err}"),
        })?;

    let payload_len =
        usize::try_from(header.payload_len).map_err(|_| SandboxError::BudgetExceeded {
            reason: String::from("sandbox request payload_len exceeds platform usize"),
        })?;
    if payload_len > max_input_bytes {
        return Err(SandboxError::BudgetExceeded {
            reason: format!(
                "sandbox request payload_len {payload_len} exceeds max_input_bytes {max_input_bytes}"
            ),
        });
    }

    let payload = read_exact_bounded(reader, payload_len, "sandbox request payload")?;
    ensure_no_trailing_bytes(reader, "sandbox request frame")?;
    Ok((header, payload))
}

/// Write a bounded length-prefixed response frame:
/// `[SANDBOX_RESP_MAGIC (4B)][body_len: u32 LE][response_json]`.
pub fn write_response_frame<W: Write>(
    writer: &mut W,
    response: &SandboxResponse,
    max_response_bytes: usize,
) -> Result<(), SandboxError> {
    let body = serde_json::to_vec(response).map_err(|err| SandboxError::InvalidFrame {
        reason: format!("failed to serialize sandbox response: {err}"),
    })?;
    if body.len() > max_response_bytes {
        return Err(SandboxError::BudgetExceeded {
            reason: format!(
                "sandbox response {} bytes exceeds max_response_bytes {max_response_bytes}",
                body.len()
            ),
        });
    }
    let body_len_u32 = u32::try_from(body.len()).map_err(|_| SandboxError::BudgetExceeded {
        reason: String::from("sandbox response length exceeds u32"),
    })?;

    writer
        .write_all(SANDBOX_RESP_MAGIC)
        .and_then(|()| writer.write_all(&body_len_u32.to_le_bytes()))
        .and_then(|()| writer.write_all(&body))
        .and_then(|()| writer.flush())
        .map_err(|err| SandboxError::Io(format!("failed writing sandbox response frame: {err}")))
}

/// Read and strictly validate a bounded length-prefixed response frame:
/// `[SANDBOX_RESP_MAGIC (4B)][body_len: u32 LE][response_json]`.
pub fn read_response_frame<R: Read>(
    reader: &mut R,
    max_response_bytes: usize,
) -> Result<SandboxResponse, SandboxError> {
    let mut prefix = [0u8; FRAME_PREFIX_BYTES];
    reader
        .read_exact(&mut prefix)
        .map_err(|err| SandboxError::InvalidFrame {
            reason: format!("truncated sandbox response frame prefix: {err}"),
        })?;
    if &prefix[0..4] != SANDBOX_RESP_MAGIC {
        return Err(SandboxError::InvalidFrame {
            reason: String::from("invalid sandbox response frame magic"),
        });
    }
    let body_len = usize::try_from(u32::from_le_bytes([
        prefix[4], prefix[5], prefix[6], prefix[7],
    ]))
    .map_err(|_| SandboxError::InvalidFrame {
        reason: String::from("sandbox response body length exceeds platform usize"),
    })?;
    if body_len == 0 || body_len > max_response_bytes {
        return Err(SandboxError::BudgetExceeded {
            reason: format!(
                "sandbox response body length {body_len} outside 1..={max_response_bytes}"
            ),
        });
    }

    let body = read_exact_bounded(reader, body_len, "sandbox response body")?;
    ensure_no_trailing_bytes(reader, "sandbox response frame")?;
    let response: SandboxResponse =
        serde_json::from_slice(&body).map_err(|err| SandboxError::InvalidFrame {
            reason: format!("malformed sandbox response JSON: {err}"),
        })?;
    Ok(response)
}

fn read_exact_bounded<R: Read>(
    reader: &mut R,
    expected_len: usize,
    label: &str,
) -> Result<Vec<u8>, SandboxError> {
    if expected_len == 0 {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(expected_len.min(MAX_FRAME_PREALLOC_BYTES));
    let expected_u64 = u64::try_from(expected_len).map_err(|_| SandboxError::BudgetExceeded {
        reason: format!("{label} length exceeds u64"),
    })?;
    let n = reader
        .by_ref()
        .take(expected_u64)
        .read_to_end(&mut out)
        .map_err(|err| SandboxError::Io(format!("failed reading {label}: {err}")))?;
    if n != expected_len {
        return Err(SandboxError::InvalidFrame {
            reason: format!("truncated {label}: expected {expected_len} bytes, got {n}"),
        });
    }
    Ok(out)
}

fn ensure_no_trailing_bytes<R: Read>(reader: &mut R, label: &str) -> Result<(), SandboxError> {
    let mut extra = [0u8; 1];
    let n = reader.read(&mut extra).map_err(|err| {
        SandboxError::Io(format!("failed checking trailing bytes on {label}: {err}"))
    })?;
    if n != 0 {
        return Err(SandboxError::InvalidFrame {
            reason: format!("unexpected trailing bytes after {label}"),
        });
    }
    Ok(())
}

/// Discover a named sandbox worker executable using an optional environment override variable,
/// sibling/parent directories of `std::env::current_exe()` (handling `target/<profile>/deps/`
/// test binaries), and `PATH`.
pub fn discover_worker_binary(
    bin_name: &str,
    env_override_var: Option<&str>,
) -> Result<PathBuf, SandboxError> {
    if let Some(env_var) = env_override_var {
        if let Some(explicit) = std::env::var_os(env_var) {
            let candidate = PathBuf::from(explicit);
            if candidate.is_file() {
                return Ok(candidate);
            }
            return Err(SandboxError::Trap {
                exit_code: None,
                signal: None,
                timed_out: false,
                detail: format!("{env_var} points to missing worker binary"),
            });
        }
    }

    let exe_name = format!("{bin_name}{}", std::env::consts::EXE_SUFFIX);
    if let Ok(current_exe) = std::env::current_exe() {
        if let Some(exe_dir) = current_exe.parent() {
            let direct = exe_dir.join(&exe_name);
            if direct.is_file() {
                return Ok(direct);
            }
            if let Some(parent_dir) = exe_dir.parent() {
                let sibling = parent_dir.join(&exe_name);
                if sibling.is_file() {
                    return Ok(sibling);
                }
            }
        }
    }

    if let Some(found) = find_executable_in_path(&exe_name) {
        return Ok(found);
    }

    Err(SandboxError::Trap {
        exit_code: None,
        signal: None,
        timed_out: false,
        detail: format!("unable to locate sandbox worker binary '{bin_name}'"),
    })
}

/// Locate the `prlimit` executable used on Linux to enforce hard `RLIMIT_AS`/`RLIMIT_CPU`/
/// `RLIMIT_NOFILE`/`RLIMIT_CORE=0` limits without `unsafe` `pre_exec` hooks.
pub fn resolve_prlimit_binary() -> Result<PathBuf, SandboxError> {
    if let Some(found) = find_executable_in_path("prlimit") {
        return Ok(found);
    }
    for standard in [
        "/run/current-system/sw/bin/prlimit",
        "/usr/bin/prlimit",
        "/bin/prlimit",
    ] {
        let candidate = PathBuf::from(standard);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err(SandboxError::Trap {
        exit_code: None,
        signal: None,
        timed_out: false,
        detail: String::from(
            "prlimit binary unavailable; refusing to execute unsandboxed Parquet worker",
        ),
    })
}

fn find_executable_in_path(name: &str) -> Option<PathBuf> {
    let path_os = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_os) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Hardened OS-isolated subprocess runner for untrusted Parquet footer inspection.
#[derive(Debug, Clone)]
pub struct SandboxedParquetRunner {
    worker_bin: PathBuf,
    extra_args: Vec<String>,
}

impl SandboxedParquetRunner {
    /// Create a runner pinned to an explicit worker executable path, verifying it exists as a file.
    pub fn new(worker_bin: PathBuf) -> Result<Self, SandboxError> {
        if !worker_bin.is_file() {
            return Err(SandboxError::Trap {
                exit_code: None,
                signal: None,
                timed_out: false,
                detail: String::from("sandbox worker path does not exist or is not a regular file"),
            });
        }
        Ok(Self {
            worker_bin,
            extra_args: Vec::new(),
        })
    }

    /// Discover a worker binary by name (with optional env override) and construct a runner.
    pub fn discover(bin_name: &str, env_override_var: Option<&str>) -> Result<Self, SandboxError> {
        let worker_bin = discover_worker_binary(bin_name, env_override_var)?;
        Self::new(worker_bin)
    }

    /// Attach fixed CLI arguments passed to the worker binary after `--`.
    #[must_use]
    pub fn with_extra_args(mut self, args: Vec<String>) -> Self {
        self.extra_args = args;
        self
    }

    /// Borrow the resolved worker binary path.
    #[must_use]
    pub fn worker_binary(&self) -> &Path {
        &self.worker_bin
    }

    /// Inspect untrusted Parquet `bytes` inside a freshly spawned, resource-limited worker process.
    pub fn inspect_parquet(
        &self,
        bytes: &[u8],
        limits: SandboxedParquetLimits,
    ) -> Result<ParquetFooterSummary, SandboxError> {
        self.execute(SandboxRequestMode::InspectParquet, bytes, limits, false)
    }

    /// Execute an explicit fault-injection self-test probe through the full OS sandbox boundary.
    pub fn run_self_test(
        &self,
        test_mode: SandboxSelfTestMode,
        limits: SandboxedParquetLimits,
    ) -> Result<ParquetFooterSummary, SandboxError> {
        self.execute(
            SandboxRequestMode::SelfTest { test_mode },
            &[],
            limits,
            true,
        )
    }

    /// Execute a single sandboxed request with hard OS resource limits, cleared environment,
    /// bounded pipe I/O, and wall-clock timeout with unconditional child kill + reap.
    pub fn execute(
        &self,
        mode: SandboxRequestMode,
        payload: &[u8],
        limits: SandboxedParquetLimits,
        allow_self_test: bool,
    ) -> Result<ParquetFooterSummary, SandboxError> {
        limits.validate()?;
        if payload.len() > limits.max_input_bytes {
            return Err(SandboxError::BudgetExceeded {
                reason: format!(
                    "sandbox Parquet payload {} bytes exceeds max_input_bytes {}",
                    payload.len(),
                    limits.max_input_bytes
                ),
            });
        }
        let payload_len =
            u64::try_from(payload.len()).map_err(|_| SandboxError::BudgetExceeded {
                reason: String::from("sandbox payload length overflowed u64"),
            })?;
        let header = SandboxRequestHeader { mode, payload_len };

        let mut cmd =
            build_sandbox_command(&self.worker_bin, &self.extra_args, limits, allow_self_test)?;
        let mut child = cmd.spawn().map_err(|err| SandboxError::Trap {
            exit_code: None,
            signal: None,
            timed_out: false,
            detail: format!("failed to spawn sandboxed Parquet worker: {err}"),
        })?;

        let Some(mut child_stdin) = child.stdin.take() else {
            reap_child(&mut child);
            return Err(SandboxError::Trap {
                exit_code: None,
                signal: None,
                timed_out: false,
                detail: String::from("sandbox worker stdin pipe unavailable"),
            });
        };
        let Some(child_stdout) = child.stdout.take() else {
            reap_child(&mut child);
            return Err(SandboxError::Trap {
                exit_code: None,
                signal: None,
                timed_out: false,
                detail: String::from("sandbox worker stdout pipe unavailable"),
            });
        };
        let Some(child_stderr) = child.stderr.take() else {
            reap_child(&mut child);
            return Err(SandboxError::Trap {
                exit_code: None,
                signal: None,
                timed_out: false,
                detail: String::from("sandbox worker stderr pipe unavailable"),
            });
        };

        let owned_payload = payload.to_vec();
        let max_input = limits.max_input_bytes;
        let writer_handle = thread::spawn(move || {
            let _ = write_request_frame(&mut child_stdin, &header, &owned_payload, max_input);
            drop(child_stdin);
        });

        let max_stdout_frame_bytes = limits.max_response_bytes.saturating_add(FRAME_PREFIX_BYTES);
        let stdout_handle =
            thread::spawn(move || read_bounded_pipe(child_stdout, max_stdout_frame_bytes));
        let stderr_handle =
            thread::spawn(move || read_bounded_pipe(child_stderr, MAX_SANDBOX_STDERR_BYTES));

        let deadline = Instant::now() + Duration::from_millis(limits.wall_timeout_ms);
        let mut timed_out = false;
        let exit_status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        timed_out = true;
                        let _ = child.kill();
                        break child.wait().map_err(|err| SandboxError::Trap {
                            exit_code: None,
                            signal: Some(9),
                            timed_out: true,
                            detail: format!("failed reaping timed-out sandbox worker: {err}"),
                        })?;
                    }
                    thread::sleep(Duration::from_millis(WAIT_POLL_INTERVAL_MS));
                }
                Err(err) => {
                    reap_child(&mut child);
                    let _ = writer_handle.join();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(SandboxError::Trap {
                        exit_code: None,
                        signal: None,
                        timed_out: false,
                        detail: format!("failed waiting on sandbox worker: {err}"),
                    });
                }
            }
        };

        let _ = writer_handle.join();
        let stdout_res = stdout_handle.join().map_err(|_| SandboxError::Trap {
            exit_code: exit_status.code(),
            signal: exit_status_signal(exit_status),
            timed_out,
            detail: String::from("sandbox stdout reader thread panicked"),
        })?;
        let stderr_summary = stderr_handle
            .join()
            .ok()
            .and_then(Result::ok)
            .map(|(buf, _)| String::from_utf8_lossy(&buf).trim().to_string())
            .unwrap_or_default();

        let exit_code = exit_status.code();
        let signal = exit_status_signal(exit_status);

        if timed_out {
            return Err(SandboxError::Trap {
                exit_code,
                signal: signal.or(Some(9)),
                timed_out: true,
                detail: format!(
                    "sandbox worker exceeded wall-clock timeout of {}ms{}",
                    limits.wall_timeout_ms,
                    format_stderr_suffix(&stderr_summary)
                ),
            });
        }

        if !exit_status.success() {
            let reason = match (signal, exit_code) {
                (Some(sig), _) => format!("child terminated by signal {sig}"),
                (None, Some(code)) => format!("child exited abnormally with code {code}"),
                (None, None) => String::from("child terminated unexpectedly"),
            };
            return Err(SandboxError::Trap {
                exit_code,
                signal,
                timed_out: false,
                detail: format!("{reason}{}", format_stderr_suffix(&stderr_summary)),
            });
        }

        let (stdout_bytes, stdout_truncated) = stdout_res.map_err(|err| SandboxError::Trap {
            exit_code,
            signal,
            timed_out: false,
            detail: format!("failed reading sandbox worker stdout: {err}"),
        })?;
        if stdout_truncated {
            return Err(SandboxError::BudgetExceeded {
                reason: format!(
                    "sandbox worker stdout exceeded max_response_bytes ({}) + header framing",
                    limits.max_response_bytes
                ),
            });
        }

        let mut cursor = Cursor::new(stdout_bytes);
        let response = read_response_frame(&mut cursor, limits.max_response_bytes)?;
        response.into_result()
    }
}

fn build_sandbox_command(
    worker_bin: &Path,
    extra_args: &[String],
    limits: SandboxedParquetLimits,
    allow_self_test: bool,
) -> Result<Command, SandboxError> {
    #[cfg(target_os = "linux")]
    let mut cmd = {
        let prlimit = resolve_prlimit_binary()?;
        let mut c = Command::new(prlimit);
        c.arg(format!("--as={}", limits.rlimit_as_bytes))
            .arg(format!("--cpu={}", limits.rlimit_cpu_secs))
            .arg(format!("--nofile={}", limits.rlimit_nofile))
            .arg("--core=0")
            .arg("--")
            .arg(worker_bin);
        c
    };

    #[cfg(not(target_os = "linux"))]
    let mut cmd = Command::new(worker_bin);

    cmd.args(extra_args)
        .env_clear()
        .env("POLARS_MAX_THREADS", "1")
        .env("RAYON_NUM_THREADS", "1")
        .env("MALLOC_ARENA_MAX", "1")
        .env("RUST_BACKTRACE", "0")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if allow_self_test {
        cmd.env(SANDBOX_SELF_TEST_ENV, "1");
    }

    Ok(cmd)
}

fn reap_child(child: &mut std::process::Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn read_bounded_pipe<R: Read>(reader: R, max_bytes: usize) -> io::Result<(Vec<u8>, bool)> {
    let cap_plus_one = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut out = Vec::new();
    reader.take(cap_plus_one).read_to_end(&mut out)?;
    let truncated = out.len() > max_bytes;
    if truncated {
        out.truncate(max_bytes);
    }
    Ok((out, truncated))
}

fn format_stderr_suffix(stderr_summary: &str) -> String {
    if stderr_summary.is_empty() {
        String::new()
    } else {
        format!(": {stderr_summary}")
    }
}

#[cfg(unix)]
fn exit_status_signal(status: ExitStatus) -> Option<i32> {
    use std::os::unix::process::ExitStatusExt;
    status.signal()
}

#[cfg(not(unix))]
fn exit_status_signal(_status: ExitStatus) -> Option<i32> {
    None
}
