#![forbid(unsafe_code)]

//! Host-side `std` security primitives for `ca-bao.16k.v1` stores:
//!
//! - [`clock::AuthoritativeUtcClock`]: sealed host UTC wall-clock witness bounded by
//!   [`onix_ca_bao_core::MAX_SANE_UNIX_EPOCH_SECS`].
//! - [`csprng::generate_envelope_salt`]: OS CSPRNG 256-bit [`onix_ca_bao_core::EnvelopeSalt`]
//!   generation via `getrandom`.
//! - [`path`]: clean absolute path, plain filename, and ancestor non-symlink hygiene checks.
//! - [`private_dir`] (`cfg(unix)`): hardened `0700` private directory handle, `setgid`-safe atomic
//!   directory staging, CSPRNG atomic / create-new writes, bounded `0600` reads, and exclusive
//!   advisory lockfile guards.
//! - [`crash_vfs`]: deterministic syscall-level fault-injecting virtual filesystem
//!   ([`FaultInjectingFs`]), exhaustive crash-point verifier ([`verify_crash_points`]), and
//!   [`CrashCheckedCaPool`] reference model.
//! - [`chunk_pool`]: deduplicated 16 KiB `ca-bao.16k.v1` chunk pool ([`BaoChunkPool`],
//!   [`ChunkPoolEngine`]), sealed packfiles, Ciphertext-Bao envelope persistence, and monotonic
//!   compliance-retention GC.
//! - [`sandboxed_parquet`]: bounded length-prefixed Parquet sandbox IPC framing and hardened
//!   OS-isolated subprocess runner (`RLIMIT_AS`, `RLIMIT_CPU`, `RLIMIT_NOFILE`, `env_clear`,
//!   wall-clock timeout + forced reap).

pub mod chunk_pool;
pub mod clock;
pub mod crash_vfs;
pub mod csprng;
pub mod error;
pub mod path;
#[cfg(unix)]
pub mod private_dir;
pub mod sandboxed_parquet;

#[cfg(unix)]
pub use chunk_pool::BaoChunkPool;
pub use chunk_pool::{
    diff_manifests_by_chunks, BaoChunkPoolManifest, BaoPackEntry, BaoPackIndex, ChunkDiffSummary,
    ChunkPoolEngine, ChunkPoolGcReport, ChunkPoolStats, CiphertextBaoEnvelope,
    CiphertextCipherSuite, CompliancePin, DedupPutSummary, PackSummary, PinSetFile,
    WireRetentionPolicy, CIPHERTEXT_ENVELOPE_SCHEMA_V1, CIPHERTEXT_PLAINTEXT_CHUNK_BYTES,
    CIPHERTEXT_TAG_BYTES, DEFAULT_MAX_BLOB_BYTES, MAX_CHUNKS_PER_PACKFILE, MAX_METADATA_FILE_BYTES,
    MAX_PACKFILE_BYTES, PACKFILE_INDEX_SCHEMA_V1, PACKFILE_MAGIC, PIN_SET_SCHEMA_V1,
    POOL_MANIFEST_SCHEMA_V1,
};
pub use clock::AuthoritativeUtcClock;
pub use crash_vfs::{
    verify_crash_points, CrashCheckedCaPool, CrashFs, CrashVerificationReport, FaultInjectingFs,
    GcSummary, PackIndex, PackIndexEntry, PinTable, PoolManifest,
};
pub use csprng::generate_envelope_salt;
pub use error::BaoFsError;
pub use onix_ca_bao_core;
pub use path::{check_ancestors_no_symlinks, is_clean_absolute_path, validate_plain_filename};
#[cfg(unix)]
pub use private_dir::{PrivateCaDir, PrivateLockGuard};
pub use sandboxed_parquet::{
    discover_worker_binary, read_request_frame, read_response_frame, resolve_prlimit_binary,
    write_request_frame, write_response_frame, ParquetColumnChunkSummary,
    ParquetColumnStatsSummary, ParquetColumnSummary, ParquetFooterSummary, ParquetRowGroupSummary,
    SandboxError, SandboxRequestHeader, SandboxRequestMode, SandboxResponse, SandboxSelfTestMode,
    SandboxWorkerErrorKind, SandboxedParquetLimits, SandboxedParquetRunner,
    DEFAULT_SANDBOX_MAX_INPUT_BYTES, DEFAULT_SANDBOX_MAX_RESPONSE_BYTES,
    DEFAULT_SANDBOX_RLIMIT_AS_BYTES, DEFAULT_SANDBOX_RLIMIT_CPU_SECS,
    DEFAULT_SANDBOX_RLIMIT_NOFILE, DEFAULT_SANDBOX_WALL_TIMEOUT_MS, MAX_SANDBOX_HEADER_BYTES,
    MAX_SANDBOX_STDERR_BYTES, MIN_SANDBOX_RLIMIT_AS_BYTES, MIN_SANDBOX_RLIMIT_NOFILE,
    SANDBOX_REQ_MAGIC, SANDBOX_RESP_MAGIC, SANDBOX_SELF_TEST_ENV,
};
