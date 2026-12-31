//! Zero-copy `ca_bao` content-addressed handoff staging/verification and Linux `memfd_sealed`
//! immutable descriptor helpers (`#![forbid(unsafe_code)]`).
//!
//! - `ca_bao` staging writes `store_dir/blobs/<bao_root>.bin` and
//!   `store_dir/manifests/<bao_root>.json` through [`crate::PrivateCaDir`] (`0700` directories,
//!   `0600` CSPRNG atomic files, `O_NOFOLLOW`, bounded reads) and verifies every 16 KiB
//!   `ca-bao.16k.v1` chunk leaf, folded Merkle root, and whole-blob BLAKE3 digest.
//! - `memfd_sealed` creates `MFD_CLOEXEC | MFD_ALLOW_SEALING` descriptors on Linux, applies
//!   `F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE`, and verifies immutable seals,
//!   anonymous unlinked regular file identity, UID ownership, and size bounds fail-closed.

use std::path::Path;

use onix_ca_bao_core::merkle::{
    blake3_hex, compute_bao_leaf_hexes, constant_time_eq, expected_chunk_count,
    fold_bao_root_from_leaf_hexes, hash_bao_leaf_hex, is_canonical_blake3_hex, BAO_CHUNK_BYTES,
    BAO_CHUNK_BYTES_U32, EMPTY_BAO_ROOT_BLAKE3, EMPTY_CONTENT_BLAKE3,
};
use onix_ca_bao_core::BaoCoreError;
use serde::{Deserialize, Serialize};

use crate::error::BaoFsError;
use crate::path::is_clean_absolute_path;

/// Neutral default schema identifier for [`CaBaoHandoffManifest`].
///
/// Consumers with a protocol-specific manifest schema string may pass it explicitly via
/// [`stage_ca_bao_payload_with_schema`], [`resolve_ca_bao_payload_bytes_with_schema`],
/// [`encode_ca_bao_manifest_json_with_schema`], and [`verify_ca_bao_manifest_and_bytes_with_schema`].
pub const CA_BAO_HANDOFF_MANIFEST_SCHEMA_V1: &str = "onix.ca-bao.handoff-manifest.v1";

/// Maximum permitted serialized byte size of a `ca_bao` handoff manifest JSON document (`4 MiB`).
pub const CA_BAO_MANIFEST_MAX_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum permitted serialized byte size of a `ca_bao` handoff manifest as `usize` (`4 MiB`).
pub const CA_BAO_MANIFEST_MAX_BYTES_USIZE: usize = 4 * 1024 * 1024;

/// Subdirectory holding raw content-addressed `<bao_root>.bin` payloads inside a CA store.
pub const CA_BAO_BLOBS_SUBDIR: &str = "blobs";

/// Subdirectory holding `<bao_root>.json` manifests inside a CA store.
pub const CA_BAO_MANIFESTS_SUBDIR: &str = "manifests";

const MAX_IROH_TICKET_BYTES: usize = 4096;
const MAX_SCHEMA_BYTES: usize = 256;
const DEFAULT_MEMFD_NAME: &str = "onix-ca-bao-handoff";

/// Content-addressed 16 KiB Bao-verified blob reference with optional transport ticket and
/// redaction proof digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaBaoBlobRef {
    /// Canonical 64-character lowercase hex `ca-bao.16k.v1` Merkle root digest.
    pub bao_root_blake3: String,
    /// Canonical 64-character lowercase hex whole-payload BLAKE3 digest.
    pub content_blake3: String,
    /// Exact byte length of the raw payload.
    pub total_bytes: u64,
    /// Fixed chunk size in bytes (must equal [`BAO_CHUNK_BYTES_U32`] = `16_384`).
    pub chunk_bytes: u32,
    /// Optional out-of-band Iroh blob ticket for remote fallback resolution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iroh_blob_ticket: Option<String>,
    /// Optional canonical 64-character lowercase hex BLAKE3 redaction proof digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redaction_proof_blake3: Option<String>,
}

impl CaBaoBlobRef {
    /// Validate structural, digest, chunk-size, and optional-field invariants fail-closed.
    pub fn validate(&self) -> Result<(), BaoFsError> {
        if !is_canonical_blake3_hex(&self.bao_root_blake3) {
            return Err(BaoFsError::Core(BaoCoreError::InvalidDigestHex {
                field: "bao_root_blake3",
                value: self.bao_root_blake3.clone(),
            }));
        }
        if !is_canonical_blake3_hex(&self.content_blake3) {
            return Err(BaoFsError::Core(BaoCoreError::InvalidDigestHex {
                field: "content_blake3",
                value: self.content_blake3.clone(),
            }));
        }
        if self.chunk_bytes != BAO_CHUNK_BYTES_U32 {
            return Err(BaoFsError::Core(BaoCoreError::LimitExceeded {
                reason: "ca_bao chunk_bytes must be 16384",
            }));
        }
        if self.total_bytes == 0
            && (self.bao_root_blake3 != EMPTY_BAO_ROOT_BLAKE3
                || self.content_blake3 != EMPTY_CONTENT_BLAKE3)
        {
            return Err(BaoFsError::Core(BaoCoreError::ProofRootMismatch {
                expected: EMPTY_BAO_ROOT_BLAKE3.to_string(),
                actual: self.bao_root_blake3.clone(),
            }));
        }
        if let Some(ticket) = &self.iroh_blob_ticket {
            validate_ticket(ticket)?;
        }
        if let Some(proof) = &self.redaction_proof_blake3 {
            if !is_canonical_blake3_hex(proof) {
                return Err(BaoFsError::Core(BaoCoreError::InvalidDigestHex {
                    field: "redaction_proof_blake3",
                    value: proof.clone(),
                }));
            }
        }
        Ok(())
    }
}

/// Wire JSON manifest persisted alongside `<bao_root>.bin` in a local `ca_bao` handoff store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaBaoHandoffManifest {
    /// Schema identifier (default: [`CA_BAO_HANDOFF_MANIFEST_SCHEMA_V1`]).
    pub schema: String,
    /// Exact payload length in bytes.
    pub total_bytes: u64,
    /// Fixed chunk size in bytes (`16_384`).
    pub chunk_bytes: u32,
    /// Whole-payload BLAKE3 hex digest.
    pub content_blake3: String,
    /// Canonical `ca-bao.16k.v1` Merkle root hex digest.
    pub bao_root_blake3: String,
    /// Ordered 16 KiB `ca-bao.16k.v1` leaf hex digests.
    pub chunk_hashes: Vec<String>,
}

fn validate_ticket(ticket: &str) -> Result<(), BaoFsError> {
    if ticket.is_empty()
        || ticket.len() > MAX_IROH_TICKET_BYTES
        || ticket.chars().any(char::is_control)
        || ticket.starts_with(char::is_whitespace)
        || ticket.ends_with(char::is_whitespace)
    {
        return Err(BaoFsError::UnsafePath(String::from(
            "iroh_blob_ticket must be non-empty, bounded, trimmed, and free of control characters",
        )));
    }
    Ok(())
}

fn validate_schema_name(schema: &str) -> Result<(), BaoFsError> {
    if schema.is_empty()
        || schema.len() > MAX_SCHEMA_BYTES
        || schema.chars().any(char::is_control)
        || schema.starts_with(char::is_whitespace)
        || schema.ends_with(char::is_whitespace)
    {
        return Err(BaoFsError::UnsafePath(String::from(
            "ca_bao manifest schema must be non-empty, bounded, trimmed, and free of control characters",
        )));
    }
    Ok(())
}

/// Compute a canonical [`CaBaoHandoffManifest`] JSON document and matching [`CaBaoBlobRef`]
/// for `bytes` using [`CA_BAO_HANDOFF_MANIFEST_SCHEMA_V1`].
pub fn encode_ca_bao_manifest_json(bytes: &[u8]) -> Result<(CaBaoBlobRef, String), BaoFsError> {
    encode_ca_bao_manifest_json_with_schema(CA_BAO_HANDOFF_MANIFEST_SCHEMA_V1, bytes)
}

/// Compute a canonical [`CaBaoHandoffManifest`] JSON document and matching [`CaBaoBlobRef`]
/// for `bytes` using an explicit caller-supplied `schema` identifier.
pub fn encode_ca_bao_manifest_json_with_schema(
    schema: &str,
    bytes: &[u8],
) -> Result<(CaBaoBlobRef, String), BaoFsError> {
    validate_schema_name(schema)?;
    let total_bytes = u64::try_from(bytes.len()).map_err(|_| BaoFsError::SizeExceeded {
        actual: u64::MAX,
        max: u64::MAX,
    })?;
    let chunk_hashes = compute_bao_leaf_hexes(bytes);
    let bao_root_blake3 = fold_bao_root_from_leaf_hexes(&chunk_hashes, total_bytes)?;
    let content_blake3 = blake3_hex(bytes);
    let bao_ref = CaBaoBlobRef {
        bao_root_blake3: bao_root_blake3.clone(),
        content_blake3: content_blake3.clone(),
        total_bytes,
        chunk_bytes: BAO_CHUNK_BYTES_U32,
        iroh_blob_ticket: None,
        redaction_proof_blake3: None,
    };
    bao_ref.validate()?;
    let manifest = CaBaoHandoffManifest {
        schema: schema.to_string(),
        total_bytes,
        chunk_bytes: BAO_CHUNK_BYTES_U32,
        content_blake3,
        bao_root_blake3,
        chunk_hashes,
    };
    let mut json = serde_json::to_string_pretty(&manifest).map_err(|err| {
        BaoFsError::Io(format!("failed to serialize ca_bao manifest JSON: {err}"))
    })?;
    json.push('\n');
    let manifest_len = u64::try_from(json.len()).unwrap_or(u64::MAX);
    if manifest_len > CA_BAO_MANIFEST_MAX_BYTES {
        return Err(BaoFsError::SizeExceeded {
            actual: manifest_len,
            max: CA_BAO_MANIFEST_MAX_BYTES,
        });
    }
    Ok((bao_ref, json))
}

/// Cryptographically verify a `ca_bao` JSON manifest and raw blob bytes against `bao_ref`
/// using [`CA_BAO_HANDOFF_MANIFEST_SCHEMA_V1`].
pub fn verify_ca_bao_manifest_and_bytes(
    manifest_json: &[u8],
    bao_ref: &CaBaoBlobRef,
    blob_bytes: &[u8],
) -> Result<CaBaoHandoffManifest, BaoFsError> {
    verify_ca_bao_manifest_and_bytes_with_schema(
        CA_BAO_HANDOFF_MANIFEST_SCHEMA_V1,
        manifest_json,
        bao_ref,
        blob_bytes,
    )
}

/// Cryptographically verify a `ca_bao` JSON manifest and raw blob bytes against `bao_ref`
/// and an explicit `expected_schema`.
pub fn verify_ca_bao_manifest_and_bytes_with_schema(
    expected_schema: &str,
    manifest_json: &[u8],
    bao_ref: &CaBaoBlobRef,
    blob_bytes: &[u8],
) -> Result<CaBaoHandoffManifest, BaoFsError> {
    validate_schema_name(expected_schema)?;
    let manifest_len = u64::try_from(manifest_json.len()).unwrap_or(u64::MAX);
    if manifest_len > CA_BAO_MANIFEST_MAX_BYTES {
        return Err(BaoFsError::SizeExceeded {
            actual: manifest_len,
            max: CA_BAO_MANIFEST_MAX_BYTES,
        });
    }
    bao_ref.validate()?;
    let manifest: CaBaoHandoffManifest = serde_json::from_slice(manifest_json).map_err(|err| {
        BaoFsError::Io(format!(
            "ca_bao manifest JSON is malformed or contains unknown fields: {err}"
        ))
    })?;
    verify_manifest_metadata(&manifest, expected_schema, bao_ref)?;
    verify_blob_chunks_and_content(&manifest, bao_ref, blob_bytes)?;
    Ok(manifest)
}

fn verify_manifest_metadata(
    manifest: &CaBaoHandoffManifest,
    expected_schema: &str,
    bao_ref: &CaBaoBlobRef,
) -> Result<(), BaoFsError> {
    if manifest.schema != expected_schema {
        return Err(BaoFsError::Io(format!(
            "ca_bao manifest schema mismatch: expected {expected_schema:?}, got {:?}",
            manifest.schema
        )));
    }
    if manifest.chunk_bytes != BAO_CHUNK_BYTES_U32 {
        return Err(BaoFsError::Core(BaoCoreError::LimitExceeded {
            reason: "ca_bao manifest chunk_bytes must be 16384",
        }));
    }
    if manifest.total_bytes != bao_ref.total_bytes {
        return Err(BaoFsError::SizeExceeded {
            actual: manifest.total_bytes,
            max: bao_ref.total_bytes,
        });
    }
    if !constant_time_eq(
        manifest.content_blake3.as_bytes(),
        bao_ref.content_blake3.as_bytes(),
    ) {
        return Err(BaoFsError::Core(BaoCoreError::ProofRootMismatch {
            expected: bao_ref.content_blake3.clone(),
            actual: manifest.content_blake3.clone(),
        }));
    }
    if !constant_time_eq(
        manifest.bao_root_blake3.as_bytes(),
        bao_ref.bao_root_blake3.as_bytes(),
    ) {
        return Err(BaoFsError::Core(BaoCoreError::ProofRootMismatch {
            expected: bao_ref.bao_root_blake3.clone(),
            actual: manifest.bao_root_blake3.clone(),
        }));
    }
    let expected_chunks = expected_chunk_count(bao_ref.total_bytes);
    let actual_chunks = u64::try_from(manifest.chunk_hashes.len()).unwrap_or(u64::MAX);
    if actual_chunks != expected_chunks {
        return Err(BaoFsError::Core(BaoCoreError::ChunkCountMismatch {
            expected: expected_chunks,
            actual: actual_chunks,
        }));
    }
    let folded_root = fold_bao_root_from_leaf_hexes(&manifest.chunk_hashes, manifest.total_bytes)?;
    if !constant_time_eq(folded_root.as_bytes(), bao_ref.bao_root_blake3.as_bytes()) {
        return Err(BaoFsError::Core(BaoCoreError::ProofRootMismatch {
            expected: bao_ref.bao_root_blake3.clone(),
            actual: folded_root,
        }));
    }
    Ok(())
}

fn verify_blob_chunks_and_content(
    manifest: &CaBaoHandoffManifest,
    bao_ref: &CaBaoBlobRef,
    blob_bytes: &[u8],
) -> Result<(), BaoFsError> {
    let actual_len = u64::try_from(blob_bytes.len()).unwrap_or(u64::MAX);
    if actual_len != bao_ref.total_bytes {
        return Err(BaoFsError::SizeExceeded {
            actual: actual_len,
            max: bao_ref.total_bytes,
        });
    }
    for (idx, chunk) in blob_bytes.chunks(BAO_CHUNK_BYTES).enumerate() {
        let chunk_index = u64::try_from(idx).unwrap_or(u64::MAX);
        let expected_leaf = manifest.chunk_hashes.get(idx).ok_or(BaoFsError::Core(
            BaoCoreError::ChunkIndexOutOfBounds {
                chunk_index,
                total_chunks: u64::try_from(manifest.chunk_hashes.len()).unwrap_or(u64::MAX),
            },
        ))?;
        let actual_leaf = hash_bao_leaf_hex(chunk_index, chunk);
        if !constant_time_eq(actual_leaf.as_bytes(), expected_leaf.as_bytes()) {
            return Err(BaoFsError::Core(BaoCoreError::ChunkLeafMismatch {
                chunk_index,
                expected: expected_leaf.clone(),
                actual: actual_leaf,
            }));
        }
    }
    let actual_content = blake3_hex(blob_bytes);
    if !constant_time_eq(actual_content.as_bytes(), bao_ref.content_blake3.as_bytes()) {
        return Err(BaoFsError::Core(BaoCoreError::ProofRootMismatch {
            expected: bao_ref.content_blake3.clone(),
            actual: actual_content,
        }));
    }
    Ok(())
}

fn validate_store_dir(store_dir: &Path) -> Result<(), BaoFsError> {
    if !is_clean_absolute_path(store_dir) {
        return Err(BaoFsError::UnsafePath(String::from(
            "ca_bao store_dir must be a clean absolute path without traversal or control characters",
        )));
    }
    Ok(())
}

/// Stage raw payload `bytes` atomically at `0600` into `store_dir/blobs/<bao_root>.bin` and
/// `store_dir/manifests/<bao_root>.json` using [`crate::PrivateCaDir`] and
/// [`CA_BAO_HANDOFF_MANIFEST_SCHEMA_V1`].
pub fn stage_ca_bao_payload(store_dir: &Path, bytes: &[u8]) -> Result<CaBaoBlobRef, BaoFsError> {
    stage_ca_bao_payload_with_schema(store_dir, CA_BAO_HANDOFF_MANIFEST_SCHEMA_V1, bytes)
}

/// Stage raw payload `bytes` atomically at `0600` into `store_dir/blobs/<bao_root>.bin` and
/// `store_dir/manifests/<bao_root>.json` using an explicit `schema` identifier.
#[cfg(unix)]
pub fn stage_ca_bao_payload_with_schema(
    store_dir: &Path,
    schema: &str,
    bytes: &[u8],
) -> Result<CaBaoBlobRef, BaoFsError> {
    validate_store_dir(store_dir)?;
    let (bao_ref, manifest_json) = encode_ca_bao_manifest_json_with_schema(schema, bytes)?;
    let root_dir = crate::PrivateCaDir::ensure_root_dir(store_dir)?;
    let blobs_dir = root_dir.ensure_subdir(CA_BAO_BLOBS_SUBDIR)?;
    let manifests_dir = root_dir.ensure_subdir(CA_BAO_MANIFESTS_SUBDIR)?;

    let blob_name = format!("{}.bin", bao_ref.bao_root_blake3);
    let manifest_name = format!("{}.json", bao_ref.bao_root_blake3);
    blobs_dir.write_atomic(&blob_name, bytes)?;
    manifests_dir.write_atomic(&manifest_name, manifest_json.as_bytes())?;
    Ok(bao_ref)
}

/// Stage raw payload `bytes` fail-closed on non-Unix platforms lacking POSIX `0700`/`0600` isolation.
#[cfg(not(unix))]
pub fn stage_ca_bao_payload_with_schema(
    _store_dir: &Path,
    _schema: &str,
    _bytes: &[u8],
) -> Result<CaBaoBlobRef, BaoFsError> {
    Err(BaoFsError::PermissionDenied(String::from(
        "ca_bao handoff staging requires Unix 0700/0600 permissions",
    )))
}

/// Resolve and cryptographically verify a staged `ca_bao` payload from `store_dir` using
/// [`CA_BAO_HANDOFF_MANIFEST_SCHEMA_V1`].
pub fn resolve_ca_bao_payload_bytes(
    store_dir: &Path,
    bao_ref: &CaBaoBlobRef,
    max_bytes: u64,
) -> Result<Vec<u8>, BaoFsError> {
    resolve_ca_bao_payload_bytes_with_schema(
        store_dir,
        CA_BAO_HANDOFF_MANIFEST_SCHEMA_V1,
        bao_ref,
        max_bytes,
    )
}

/// Resolve and cryptographically verify a staged `ca_bao` payload from `store_dir` using an
/// explicit `expected_schema`.
#[cfg(unix)]
pub fn resolve_ca_bao_payload_bytes_with_schema(
    store_dir: &Path,
    expected_schema: &str,
    bao_ref: &CaBaoBlobRef,
    max_bytes: u64,
) -> Result<Vec<u8>, BaoFsError> {
    validate_store_dir(store_dir)?;
    validate_schema_name(expected_schema)?;
    bao_ref.validate()?;
    if bao_ref.total_bytes > max_bytes {
        return Err(BaoFsError::SizeExceeded {
            actual: bao_ref.total_bytes,
            max: max_bytes,
        });
    }
    let max_blob_usize = usize::try_from(max_bytes).unwrap_or(usize::MAX);

    let root_dir = crate::PrivateCaDir::open_existing(store_dir)?;
    let blobs_dir = crate::PrivateCaDir::open_existing(&root_dir.root().join(CA_BAO_BLOBS_SUBDIR))?;
    let manifests_dir =
        crate::PrivateCaDir::open_existing(&root_dir.root().join(CA_BAO_MANIFESTS_SUBDIR))?;

    let manifest_name = format!("{}.json", bao_ref.bao_root_blake3);
    let blob_name = format!("{}.bin", bao_ref.bao_root_blake3);

    let manifest_bytes =
        manifests_dir.read_bounded(&manifest_name, CA_BAO_MANIFEST_MAX_BYTES_USIZE)?;
    let blob_bytes = blobs_dir.read_bounded(&blob_name, max_blob_usize)?;
    let _ = verify_ca_bao_manifest_and_bytes_with_schema(
        expected_schema,
        &manifest_bytes,
        bao_ref,
        &blob_bytes,
    )?;
    Ok(blob_bytes)
}

/// Resolve a `ca_bao` payload fail-closed on non-Unix platforms lacking POSIX `0700`/`0600` isolation.
#[cfg(not(unix))]
pub fn resolve_ca_bao_payload_bytes_with_schema(
    _store_dir: &Path,
    _expected_schema: &str,
    _bao_ref: &CaBaoBlobRef,
    _max_bytes: u64,
) -> Result<Vec<u8>, BaoFsError> {
    Err(BaoFsError::PermissionDenied(String::from(
        "ca_bao handoff resolution requires Unix 0700/0600 permissions",
    )))
}

// ---------------------------------------------------------------------------
// Linux `memfd_sealed` Immutable Handoff Primitives (Zero `unsafe`)
// ---------------------------------------------------------------------------

/// Parsed canonical `/proc/<pid|self>/fd/<fd>` reference validated by
/// [`validate_memfd_sealed_path_syntax`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemfdProcPath {
    /// `/proc/self/fd/<fd>`
    SelfFd { fd: u32 },
    /// `/proc/<pid>/fd/<fd>`
    PidFd { pid: u32, fd: u32 },
}

impl MemfdProcPath {
    /// Return the numeric file descriptor index.
    #[must_use]
    pub const fn fd(self) -> u32 {
        match self {
            Self::SelfFd { fd } | Self::PidFd { fd, .. } => fd,
        }
    }

    /// Return `Some(pid)` for `/proc/<pid>/fd/<fd>`, or `None` for `/proc/self/fd/<fd>`.
    #[must_use]
    pub const fn pid(self) -> Option<u32> {
        match self {
            Self::SelfFd { .. } => None,
            Self::PidFd { pid, .. } => Some(pid),
        }
    }
}

/// Return `true` when this build target supports Linux sealed `memfd` handoffs.
#[must_use]
pub const fn is_memfd_sealed_supported() -> bool {
    cfg!(target_os = "linux")
}

/// Strictly validate that `artifact_ref` matches `/proc/self/fd/<digits>` or
/// `/proc/<pid>/fd/<digits>` with no URI schemes, control characters, traversal, or extra segments.
pub fn validate_memfd_sealed_path_syntax(artifact_ref: &str) -> Result<MemfdProcPath, BaoFsError> {
    if artifact_ref.is_empty()
        || artifact_ref.contains("://")
        || artifact_ref.chars().any(char::is_control)
        || artifact_ref.starts_with(char::is_whitespace)
        || artifact_ref.ends_with(char::is_whitespace)
    {
        return Err(BaoFsError::UnsafePath(String::from(
            "memfd_sealed path must be a plain path without URI scheme, whitespace padding, or control characters",
        )));
    }
    if artifact_ref.contains("..") || artifact_ref.contains("//") || artifact_ref.ends_with('/') {
        return Err(BaoFsError::UnsafePath(String::from(
            "memfd_sealed path must not contain traversal, duplicate slashes, or trailing slash",
        )));
    }
    let rest = artifact_ref.strip_prefix("/proc/").ok_or_else(|| {
        BaoFsError::UnsafePath(String::from(
            "memfd_sealed path must use /proc/<pid>/fd/<fd> or /proc/self/fd/<fd>",
        ))
    })?;
    let (pid_part, fd_part) = rest.split_once("/fd/").ok_or_else(|| {
        BaoFsError::UnsafePath(String::from(
            "memfd_sealed path must use /proc/<pid>/fd/<fd> or /proc/self/fd/<fd>",
        ))
    })?;
    let fd = parse_strict_ascii_u32(fd_part, "fd")?;
    if fd > i32::MAX as u32 {
        return Err(BaoFsError::UnsafePath(String::from(
            "memfd_sealed fd exceeds c_int bounds",
        )));
    }
    if pid_part == "self" {
        return Ok(MemfdProcPath::SelfFd { fd });
    }
    let pid = parse_strict_ascii_u32(pid_part, "pid")?;
    if pid == 0 {
        return Err(BaoFsError::UnsafePath(String::from(
            "memfd_sealed pid must be greater than zero",
        )));
    }
    Ok(MemfdProcPath::PidFd { pid, fd })
}

fn parse_strict_ascii_u32(raw: &str, label: &str) -> Result<u32, BaoFsError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(BaoFsError::UnsafePath(format!(
            "memfd_sealed {label} must contain only ASCII digits"
        )));
    }
    raw.parse::<u32>()
        .map_err(|_| BaoFsError::UnsafePath(format!("memfd_sealed {label} overflows u32")))
}

/// RAII handle owning an immutably sealed Linux `memfd` (`F_SEAL_SEAL | F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW`).
#[derive(Debug)]
pub struct SealedMemfd {
    #[cfg(target_os = "linux")]
    file: std::fs::File,
    len: u64,
}

impl SealedMemfd {
    /// Return the exact sealed payload length in bytes.
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.len
    }

    /// Return `true` when the sealed payload is 0 bytes long.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Borrow the underlying [`std::fs::File`] on Linux.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn as_file(&self) -> &std::fs::File {
        &self.file
    }

    /// Return the `/proc/self/fd/<fd>` path referencing this sealed descriptor on Linux.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn self_fd_path(&self) -> String {
        use std::os::fd::AsRawFd;
        format!("/proc/self/fd/{}", self.file.as_raw_fd())
    }

    /// Return the `/proc/<pid>/fd/<fd>` path referencing this sealed descriptor on Linux.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn proc_pid_fd_path(&self) -> String {
        use std::os::fd::AsRawFd;
        format!("/proc/{}/fd/{}", std::process::id(), self.file.as_raw_fd())
    }
}

#[cfg(target_os = "linux")]
impl std::os::fd::AsFd for SealedMemfd {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.file.as_fd()
    }
}

/// Create, populate, rewind, and immutably seal a Linux `memfd` containing `bytes` with zero `unsafe`.
pub fn create_sealed_memfd_with_bytes(bytes: &[u8]) -> Result<SealedMemfd, BaoFsError> {
    create_sealed_memfd_named(DEFAULT_MEMFD_NAME, bytes)
}

/// Create, populate, rewind, and immutably seal a named Linux `memfd` containing `bytes`
/// (`MFD_CLOEXEC | MFD_ALLOW_SEALING`, sealed with `F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE`).
#[cfg(target_os = "linux")]
pub fn create_sealed_memfd_named(name: &str, bytes: &[u8]) -> Result<SealedMemfd, BaoFsError> {
    use std::io::{Seek, SeekFrom, Write};

    use nix::fcntl::{fcntl, FcntlArg, SealFlag};
    use nix::sys::memfd::{memfd_create, MFdFlags};

    if name.is_empty() || name.len() > 240 || name.chars().any(char::is_control) {
        return Err(BaoFsError::UnsafePath(String::from(
            "memfd name must be non-empty, <= 240 bytes, and free of control characters",
        )));
    }
    let len = u64::try_from(bytes.len()).map_err(|_| BaoFsError::SizeExceeded {
        actual: u64::MAX,
        max: u64::MAX,
    })?;
    let owned_fd = memfd_create(name, MFdFlags::MFD_CLOEXEC | MFdFlags::MFD_ALLOW_SEALING)
        .map_err(|err| BaoFsError::Io(format!("memfd_create failed: {err}")))?;
    let mut file = std::fs::File::from(owned_fd);
    file.write_all(bytes)
        .map_err(|err| BaoFsError::Io(format!("failed writing memfd payload: {err}")))?;
    file.flush()
        .map_err(|err| BaoFsError::Io(format!("failed flushing memfd payload: {err}")))?;
    file.seek(SeekFrom::Start(0))
        .map_err(|err| BaoFsError::Io(format!("failed rewinding memfd descriptor: {err}")))?;

    let seals = SealFlag::F_SEAL_SEAL
        | SealFlag::F_SEAL_SHRINK
        | SealFlag::F_SEAL_GROW
        | SealFlag::F_SEAL_WRITE;
    fcntl(&file, FcntlArg::F_ADD_SEALS(seals))
        .map_err(|err| BaoFsError::Io(format!("failed applying immutable memfd seals: {err}")))?;
    let verified_len = verify_sealed_memfd_fd(&file, len)?;
    if verified_len != len {
        return Err(BaoFsError::SizeExceeded {
            actual: verified_len,
            max: len,
        });
    }
    Ok(SealedMemfd { file, len })
}

/// Fail closed on non-Linux targets where Linux `memfd_create` / `F_ADD_SEALS` are unavailable.
#[cfg(not(target_os = "linux"))]
pub fn create_sealed_memfd_named(_name: &str, _bytes: &[u8]) -> Result<SealedMemfd, BaoFsError> {
    Err(BaoFsError::PermissionDenied(String::from(
        "memfd_sealed handoff transport requires Linux",
    )))
}

/// Verify an open file descriptor is a Linux `memfd` sealed with
/// `F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW`, is an anonymous unlinked regular file owned by
/// the current effective UID, and has size `<= max_bytes`.
#[cfg(target_os = "linux")]
pub fn verify_sealed_memfd_fd<F: std::os::fd::AsFd>(
    fd: &F,
    max_bytes: u64,
) -> Result<u64, BaoFsError> {
    use std::os::fd::AsRawFd;

    use nix::fcntl::{fcntl, FcntlArg, SealFlag};
    use nix::sys::stat::{fstat, SFlag};
    use nix::unistd::geteuid;

    let raw_seals = fcntl(fd, FcntlArg::F_GET_SEALS).map_err(|err| {
        BaoFsError::PermissionDenied(format!(
            "descriptor failed F_GET_SEALS verification (not a sealable memfd): {err}"
        ))
    })?;
    let observed = SealFlag::from_bits_truncate(raw_seals);
    let required = SealFlag::F_SEAL_WRITE | SealFlag::F_SEAL_SHRINK | SealFlag::F_SEAL_GROW;
    if !observed.contains(required) {
        return Err(BaoFsError::PermissionDenied(String::from(
            "memfd descriptor is missing required F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW seals",
        )));
    }
    let stat = fstat(fd).map_err(|err| BaoFsError::Io(format!("fstat on memfd failed: {err}")))?;
    let file_type = SFlag::from_bits_truncate(stat.st_mode);
    if (file_type & SFlag::S_IFMT) != SFlag::S_IFREG {
        return Err(BaoFsError::UnsafePath(String::from(
            "memfd descriptor must be a regular file",
        )));
    }
    if stat.st_nlink != 0 {
        return Err(BaoFsError::UnsafePath(String::from(
            "memfd descriptor must be anonymous and unlinked (st_nlink == 0)",
        )));
    }
    let expected_uid = geteuid().as_raw();
    if stat.st_uid != expected_uid {
        return Err(BaoFsError::PermissionDenied(format!(
            "memfd owner UID {} does not match effective UID {expected_uid}",
            stat.st_uid
        )));
    }
    let self_link = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_fd().as_raw_fd()))
        .map_err(|err| BaoFsError::Io(format!("failed verifying /proc/self/fd target: {err}")))?;
    if !self_link.to_string_lossy().starts_with("/memfd:") {
        return Err(BaoFsError::UnsafePath(String::from(
            "descriptor target does not resolve to a kernel /memfd: entry",
        )));
    }
    let size = u64::try_from(stat.st_size).map_err(|_| BaoFsError::SizeExceeded {
        actual: u64::MAX,
        max: max_bytes,
    })?;
    if size > max_bytes {
        return Err(BaoFsError::SizeExceeded {
            actual: size,
            max: max_bytes,
        });
    }
    Ok(size)
}

/// Fail closed on non-Linux Unix targets lacking Linux `F_GET_SEALS` / `/proc/self/fd` memfd checks.
#[cfg(all(unix, not(target_os = "linux")))]
pub fn verify_sealed_memfd_fd<F: std::os::fd::AsFd>(
    _fd: &F,
    _max_bytes: u64,
) -> Result<u64, BaoFsError> {
    Err(BaoFsError::PermissionDenied(String::from(
        "memfd_sealed descriptor verification requires Linux",
    )))
}

/// Fail closed on non-Unix targets lacking POSIX descriptors and Linux `memfd` seals.
#[cfg(not(unix))]
pub fn verify_sealed_memfd_fd<F>(_fd: &F, _max_bytes: u64) -> Result<u64, BaoFsError> {
    Err(BaoFsError::PermissionDenied(String::from(
        "memfd_sealed descriptor verification requires Linux",
    )))
}

/// Open, verify seals/ownership/bounds, and read a bounded sealed Linux `memfd` referenced by
/// `/proc/<pid>/fd/<fd>` or `/proc/self/fd/<fd>`.
#[cfg(target_os = "linux")]
pub fn read_verified_sealed_memfd_path(
    artifact_ref: &str,
    expected_pid: Option<u32>,
    max_bytes: u64,
) -> Result<Vec<u8>, BaoFsError> {
    use std::io::{Read, Seek, SeekFrom};

    use nix::fcntl::{open, OFlag};
    use nix::sys::stat::Mode;

    let parsed = validate_memfd_sealed_path_syntax(artifact_ref)?;
    if let Some(req_pid) = expected_pid {
        if parsed.pid() != Some(req_pid) {
            return Err(BaoFsError::PermissionDenied(format!(
                "memfd_sealed path pid {:?} does not match expected pid {req_pid}",
                parsed.pid()
            )));
        }
    }
    let fd = open(
        artifact_ref,
        OFlag::O_RDONLY | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| BaoFsError::Io(format!("failed opening memfd_sealed path: {err}")))?;
    let declared_size = verify_sealed_memfd_fd(&fd, max_bytes)?;
    let mut file = std::fs::File::from(fd);
    file.seek(SeekFrom::Start(0))
        .map_err(|err| BaoFsError::Io(format!("failed rewinding opened memfd: {err}")))?;
    let prealloc = usize::try_from(declared_size)
        .unwrap_or(64 * 1024)
        .min(64 * 1024);
    let mut bytes = Vec::with_capacity(prealloc);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|err| BaoFsError::Io(format!("failed reading memfd payload: {err}")))?;
    let actual_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if actual_len > max_bytes || actual_len != declared_size {
        return Err(BaoFsError::SizeExceeded {
            actual: actual_len,
            max: declared_size.min(max_bytes),
        });
    }
    Ok(bytes)
}

/// Fail closed on non-Linux targets lacking Linux `/proc/<pid>/fd/<fd>` sealed memfd transport.
#[cfg(not(target_os = "linux"))]
pub fn read_verified_sealed_memfd_path(
    artifact_ref: &str,
    _expected_pid: Option<u32>,
    _max_bytes: u64,
) -> Result<Vec<u8>, BaoFsError> {
    let _ = validate_memfd_sealed_path_syntax(artifact_ref)?;
    Err(BaoFsError::PermissionDenied(String::from(
        "memfd_sealed handoff transport requires Linux",
    )))
}
