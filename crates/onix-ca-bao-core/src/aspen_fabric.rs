//! Pure `#![no_std]` + `alloc` Aspen + Iroh cryptographic fabric kernel.
//!
//! Deterministic, byte-exact, `#![forbid(unsafe_code)]` primitives covering:
//! 1. Validated canonical lowercase 64-hex digests ([`Blake3Hex`]) and Ed25519 peer IDs
//!    ([`IrohEndpointIdHex`], [`IrohPeerPinPolicy`], [`IrohPeerPinWitness`]).
//! 2. Content-addressed chunked BLAKE3 blob manifests (`aspen.iroh-blob-manifest.v1`:
//!    [`IrohBlobChunk`], [`IrohBlobManifest`], [`VerifiedBlobManifest`]).
//! 3. Verifiable zero-retention PII purge receipts (`aspen.retention-purge-receipt.v1`:
//!    [`PiiPurgeEntry`], [`PiiPurgeReceipt`], [`RetentionPurgeWitness`]).
//! 4. Attenuable single-tag Macaroon UCAN capability chains (`aspen.capability-chain.v1`:
//!    [`AspenActionScope`], [`ReplaceAllRequirement`], [`AspenRootGrantSpec`],
//!    [`AspenAttenuationSpec`], [`AspenCapabilityGrant`], [`AspenCapabilityChain`],
//!    [`CapabilityVerifyOptions`], [`AspenCapabilityWitness`], [`encode_capability_header`],
//!    [`decode_capability_header`]).
//! 5. Content-addressed Prolly world commits & O(Delta) structural diffs
//!    (`aspen.prolly-world-commit.v1`: [`ProllyBucket`], [`ProllyWorldCommit`],
//!    [`ProllyWorldDiff`], [`diff_world_commits`], [`try_diff_world_commits`]).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::str::FromStr;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::error::BaoCoreError;
use crate::merkle::{decode_blake3_hex, encode_blake3_hex, is_canonical_blake3_hex};

/// Canonical schema version for attenuable Aspen UCAN capability chains.
pub const ASPEN_CAPABILITY_SCHEMA_V1: &str = "aspen.capability-chain.v1";

/// Canonical schema version for Iroh verified chunked BLAKE3 blob manifests.
pub const ASPEN_IROH_BLOB_SCHEMA_V1: &str = "aspen.iroh-blob-manifest.v1";

/// Canonical schema version for content-addressed Prolly world commits.
pub const ASPEN_PROLLY_WORLD_SCHEMA_V1: &str = "aspen.prolly-world-commit.v1";

/// Canonical schema version for verifiable zero-retention PII purge receipts.
pub const ASPEN_RETENTION_PURGE_SCHEMA_V1: &str = "aspen.retention-purge-receipt.v1";

/// Canonical HTTP/H3 header carrying a serialized [`AspenCapabilityChain`].
pub const ASPEN_CAPABILITY_HEADER: &str = "X-Aspen-Capability";

/// Default chunk size (`64 KiB`) for Iroh chunked BLAKE3 blob manifests.
pub const DEFAULT_IROH_BLOB_CHUNK_SIZE: usize = 64 * 1024;

/// Maximum allowed byte length for any validated Aspen fabric identifier.
pub const MAX_IDENTIFIER_LEN: usize = 256;

/// Maximum permitted delegation depth (root + attenuated children) in an [`AspenCapabilityChain`].
pub const MAX_CAPABILITY_CHAIN_DEPTH: usize = 16;

/// Maximum decoded UTF-8 JSON byte length accepted for `X-Aspen-Capability` headers (`64 KiB`).
pub const MAX_CAPABILITY_HEADER_DECODED_BYTES: usize = 64 * 1024;

/// Maximum base64-encoded wire byte length accepted for `X-Aspen-Capability` headers (`88 KiB`).
pub const MAX_CAPABILITY_HEADER_ENCODED_BYTES: usize = 88 * 1024;

/// Maximum permitted chunk count in a single [`IrohBlobManifest`].
pub const MAX_IROH_BLOB_CHUNKS: usize = 4096;

/// Minimum permitted chunk size for multi-chunk [`IrohBlobManifest`] streams (`1 KiB`).
pub const MIN_IROH_NON_FINAL_CHUNK_BYTES: u32 = 1024;

/// Maximum permitted total byte length for a single [`IrohBlobManifest`] (`16 MiB`).
pub const MAX_IROH_SINGLE_BLOB_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum permitted entries inside a single [`ProllyBucket`].
pub const PROLLY_MAX_BUCKET_ENTRIES: usize = 256;

/// Maximum permitted Prolly buckets inside a single [`ProllyWorldCommit`].
pub const MAX_PROLLY_BUCKETS: usize = 4096;

const PROLLY_BOUNDARY_MASK: u16 = 0x000F;

// ---------------------------------------------------------------------------
// Validated 64-lowercase-hex BLAKE3 Digest Newtype
// ---------------------------------------------------------------------------

/// Validated canonical lowercase 64-character hexadecimal BLAKE3 digest.
///
/// Direct forgery fails to compile because the inner string is private:
///
/// ```compile_fail
/// use onix_ca_bao_core::aspen_fabric::Blake3Hex;
///
/// let _forged = Blake3Hex("not-a-valid-digest".to_string());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct Blake3Hex(String);

impl Blake3Hex {
    /// Validate and construct a canonical lowercase 64-hex BLAKE3 digest.
    pub fn parse(raw: impl Into<String>) -> Result<Self, BaoCoreError> {
        let candidate = raw.into();
        if !is_canonical_blake3_hex(&candidate) {
            return Err(BaoCoreError::InvalidDigestHex {
                field: "blake3_hex",
                value: candidate,
            });
        }
        Ok(Self(candidate))
    }

    /// Construct directly from 32 digest bytes.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self(encode_blake3_hex(bytes))
    }

    /// Compute the BLAKE3 digest of `data` as a validated [`Blake3Hex`].
    #[must_use]
    pub fn of_bytes(data: &[u8]) -> Self {
        Self::from_bytes(blake3::hash(data).as_bytes())
    }

    /// Decode back into the 32 raw digest bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 32] {
        decode_blake3_hex("blake3_hex", &self.0).unwrap_or([0u8; 32])
    }

    /// Borrow the canonical lowercase 64-hex string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consume and return the underlying canonical lowercase 64-hex string.
    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }
}

impl From<blake3::Hash> for Blake3Hex {
    fn from(hash: blake3::Hash) -> Self {
        Self::from_bytes(hash.as_bytes())
    }
}

impl fmt::Display for Blake3Hex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for Blake3Hex {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for Blake3Hex {
    type Err = BaoCoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<String> for Blake3Hex {
    type Error = BaoCoreError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl TryFrom<&str> for Blake3Hex {
    type Error = BaoCoreError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl<'de> Deserialize<'de> for Blake3Hex {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

// ---------------------------------------------------------------------------
// Error Surface
// ---------------------------------------------------------------------------

/// Fail-closed error surface for all Aspen + Iroh pure-core fabric operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AspenFabricError {
    /// An identifier field failed empty, whitespace, control-char, or length checks.
    InvalidIdentifier { field: &'static str, detail: String },
    /// A wire payload carried an unexpected `schema_version`.
    InvalidSchemaVersion {
        expected: &'static str,
        actual: String,
    },
    /// Capability chain contains zero grants.
    EmptyCapabilityChain,
    /// Capability chain depth exceeds [`MAX_CAPABILITY_CHAIN_DEPTH`].
    CapabilityChainTooDeep { depth: usize, max_depth: usize },
    /// Capability leaf audience does not match `expected_audience`.
    CapabilityAudienceMismatch { expected: String, actual: String },
    /// `X-Aspen-Capability` header failed encoding, framing, base64, size, or JSON validation.
    CapabilityHeaderInvalid { detail: String },
    /// Grant time window has `not_before_unix > expires_at_unix`.
    InvalidTimeWindow {
        not_before_unix: u64,
        expires_at_unix: u64,
    },
    /// Current timestamp precedes grant `not_before_unix`.
    CapabilityNotYetValid { now_unix: u64, not_before_unix: u64 },
    /// Current timestamp exceeds grant `expires_at_unix`.
    CapabilityExpired { now_unix: u64, expires_at_unix: u64 },
    /// Grant `parent_digest` linkage does not match the preceding grant.
    CapabilityParentLinkMismatch { index: usize, detail: String },
    /// Recomputed grant digest does not match `grant_digest`.
    CapabilityDigestMismatch { index: usize },
    /// Folded Macaroon keyed-BLAKE3 `tail_mac` verification failed.
    CapabilityMacVerificationFailed { index: usize },
    /// Attenuated grant attempted to widen privileges beyond its parent.
    CapabilityAttenuationViolation { index: usize, detail: String },
    /// Leaf grant does not authorize the requested [`AspenActionScope`].
    CapabilityActionDenied { required: AspenActionScope },
    /// Leaf grant does not authorize the requested operation name.
    CapabilityOperationDenied { required: String },
    /// Requested record count exceeds leaf grant `max_records`.
    CapabilityRecordLimitExceeded { requested: u64, allowed: u64 },
    /// Request requires replace-all authorization, which the leaf grant denies.
    CapabilityReplaceAllDenied,
    /// Raw Iroh `EndpointId` hex failed canonical 64-lowercase-hex validation.
    InvalidIrohEndpointId { detail: String },
    /// Strict [`IrohPeerPinPolicy`] has an empty `allowed_peers` set.
    PeerAllowlistEmpty,
    /// Remote peer is not admitted by [`IrohPeerPinPolicy`].
    PeerNotAllowed { peer: IrohEndpointIdHex },
    /// Blob chunk size is zero or below [`MIN_IROH_NON_FINAL_CHUNK_BYTES`] for multi-chunk blobs.
    InvalidChunkSize { chunk_size: usize },
    /// Requested chunk index is outside the manifest chunk list.
    BlobChunkIndexOutOfRange { index: u64, chunk_count: usize },
    /// Supplied chunk byte length does not match manifest metadata.
    BlobChunkLengthMismatch {
        index: u64,
        expected: u64,
        actual: usize,
    },
    /// Supplied chunk BLAKE3 digest does not match manifest metadata.
    BlobChunkDigestMismatch {
        index: u64,
        expected: Blake3Hex,
        actual: Blake3Hex,
    },
    /// Assembled blob length does not match manifest `total_bytes`.
    BlobTotalLengthMismatch { expected: u64, actual: usize },
    /// Recomputed blob manifest Merkle root does not match `root_digest`.
    BlobRootDigestMismatch {
        expected: Blake3Hex,
        actual: Blake3Hex,
    },
    /// Blob manifest failed structural or bounds invariants.
    BlobManifestCorrupted { detail: String },
    /// Prolly world commit failed bucket ordering, bounds, or digest verification.
    ProllyWorldCorrupted { detail: String },
    /// Zero-retention purge receipt contains zero entries.
    RetentionPurgeEmpty,
    /// A raw PII blob entry has `verified_absent == false`.
    RetentionPurgeIncomplete { blob_digest: Blake3Hex },
    /// Zero-retention purge receipt has `all_raw_blobs_purged == false`.
    RetentionPurgeFlagFalse,
    /// Recomputed purge receipt digest does not match `receipt_digest`.
    RetentionPurgeDigestMismatch {
        expected: Blake3Hex,
        actual: Blake3Hex,
    },
    /// Purge receipt contains duplicate `blob_digest` entries.
    RetentionPurgeDuplicateBlob { blob_digest: Blake3Hex },
    /// Sum of purged byte lengths overflowed `u64`.
    RetentionPurgeBytesOverflow,
    /// Keyed BLAKE3 `attestation_mac` is missing or failed constant-time verification.
    RetentionPurgeAttestationFailed,
}

impl AspenFabricError {
    fn fmt_capability_chain(&self, f: &mut fmt::Formatter<'_>) -> Option<fmt::Result> {
        let res = match self {
            Self::EmptyCapabilityChain => {
                f.write_str("capability chain must contain at least one grant")
            }
            Self::CapabilityChainTooDeep { depth, max_depth } => write!(
                f,
                "capability chain depth ({depth}) exceeds maximum allowed ({max_depth})"
            ),
            Self::CapabilityHeaderInvalid { detail } => {
                write!(f, "invalid capability header: {detail}")
            }
            Self::InvalidTimeWindow {
                not_before_unix,
                expires_at_unix,
            } => write!(
                f,
                "invalid capability time window: not_before_unix ({not_before_unix}) > expires_at_unix ({expires_at_unix})"
            ),
            Self::CapabilityParentLinkMismatch { index, detail } => write!(
                f,
                "capability parent digest link mismatch at grant index {index}: {detail}"
            ),
            Self::CapabilityDigestMismatch { index } => {
                write!(f, "capability grant digest mismatch at grant index {index}")
            }
            Self::CapabilityMacVerificationFailed { index } => write!(
                f,
                "capability keyed BLAKE3 proof MAC verification failed at grant index {index}"
            ),
            Self::CapabilityAttenuationViolation { index, detail } => write!(
                f,
                "capability monotonic attenuation violation at grant index {index}: {detail}"
            ),
            _ => return None,
        };
        Some(res)
    }

    fn fmt_capability_auth(&self, f: &mut fmt::Formatter<'_>) -> Option<fmt::Result> {
        let res = match self {
            Self::CapabilityAudienceMismatch { expected, actual } => write!(
                f,
                "capability leaf audience `{actual}` does not match expected `{expected}`"
            ),
            Self::CapabilityNotYetValid {
                now_unix,
                not_before_unix,
            } => write!(
                f,
                "capability is not yet valid at {now_unix} (not_before_unix = {not_before_unix})"
            ),
            Self::CapabilityExpired {
                now_unix,
                expires_at_unix,
            } => write!(
                f,
                "capability expired at {expires_at_unix} (now_unix = {now_unix})"
            ),
            Self::CapabilityActionDenied { required } => write!(
                f,
                "capability does not authorize action `{}`",
                required.as_str()
            ),
            Self::CapabilityOperationDenied { required } => {
                write!(f, "capability does not authorize operation `{required}`")
            }
            Self::CapabilityRecordLimitExceeded { requested, allowed } => write!(
                f,
                "requested record count ({requested}) exceeds capability max_records ({allowed})"
            ),
            Self::CapabilityReplaceAllDenied => {
                f.write_str("capability does not authorize replace-all operations")
            }
            _ => return None,
        };
        Some(res)
    }

    fn fmt_iroh_and_prolly(&self, f: &mut fmt::Formatter<'_>) -> Option<fmt::Result> {
        let res = match self {
            Self::InvalidIrohEndpointId { detail } => {
                write!(f, "invalid Iroh EndpointId hex: {detail}")
            }
            Self::PeerAllowlistEmpty => f.write_str(
                "peer pinning policy requires an explicit allowlist, but allowed_peers is empty",
            ),
            Self::PeerNotAllowed { peer } => write!(
                f,
                "peer `{peer}` is not admitted by the peer pinning allowlist"
            ),
            Self::InvalidChunkSize { chunk_size } => {
                write!(f, "blob chunk size invalid (got {chunk_size})")
            }
            Self::BlobChunkIndexOutOfRange { index, chunk_count } => write!(
                f,
                "blob chunk index {index} out of range (manifest has {chunk_count} chunk(s))"
            ),
            Self::BlobChunkLengthMismatch {
                index,
                expected,
                actual,
            } => write!(
                f,
                "blob chunk {index} length mismatch: expected {expected} bytes, got {actual}"
            ),
            Self::BlobChunkDigestMismatch {
                index,
                expected,
                actual,
            } => write!(
                f,
                "blob chunk {index} BLAKE3 digest mismatch: expected {expected}, got {actual}"
            ),
            Self::BlobTotalLengthMismatch { expected, actual } => write!(
                f,
                "assembled blob length mismatch: expected {expected} bytes, got {actual}"
            ),
            Self::BlobRootDigestMismatch { expected, actual } => write!(
                f,
                "blob manifest root digest mismatch: expected {expected}, got {actual}"
            ),
            Self::BlobManifestCorrupted { detail } => {
                write!(f, "corrupted blob manifest: {detail}")
            }
            Self::ProllyWorldCorrupted { detail } => {
                write!(f, "corrupted Prolly world commit: {detail}")
            }
            _ => return None,
        };
        Some(res)
    }

    fn fmt_retention(&self, f: &mut fmt::Formatter<'_>) -> Option<fmt::Result> {
        let res = match self {
            Self::RetentionPurgeEmpty => f.write_str(
                "zero-retention purge receipt must record at least one purged blob entry",
            ),
            Self::RetentionPurgeIncomplete { blob_digest } => {
                write!(
                    f,
                    "blob `{blob_digest}` was not verified absent after purge"
                )
            }
            Self::RetentionPurgeFlagFalse => {
                f.write_str("zero-retention purge receipt has all_raw_blobs_purged=false")
            }
            Self::RetentionPurgeDigestMismatch { expected, actual } => write!(
                f,
                "zero-retention purge receipt digest mismatch: expected {expected}, got {actual}"
            ),
            Self::RetentionPurgeDuplicateBlob { blob_digest } => write!(
                f,
                "zero-retention purge receipt contains duplicate blob_digest `{blob_digest}`"
            ),
            Self::RetentionPurgeBytesOverflow => {
                f.write_str("zero-retention purge receipt total_bytes_purged overflowed u64")
            }
            Self::RetentionPurgeAttestationFailed => f.write_str(
                "zero-retention purge receipt keyed attestation MAC verification failed",
            ),
            _ => return None,
        };
        Some(res)
    }
}

impl fmt::Display for AspenFabricError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(res) = self.fmt_capability_chain(f) {
            return res;
        }
        if let Some(res) = self.fmt_capability_auth(f) {
            return res;
        }
        if let Some(res) = self.fmt_iroh_and_prolly(f) {
            return res;
        }
        if let Some(res) = self.fmt_retention(f) {
            return res;
        }
        match self {
            Self::InvalidIdentifier { field, detail } => {
                write!(f, "invalid identifier for `{field}`: {detail}")
            }
            Self::InvalidSchemaVersion { expected, actual } => write!(
                f,
                "invalid schema version: expected `{expected}`, got `{actual}`"
            ),
            _ => f.write_str("aspen fabric verification error"),
        }
    }
}

impl core::error::Error for AspenFabricError {}

// ---------------------------------------------------------------------------
// Cryptographic & Framing Helpers
// ---------------------------------------------------------------------------

/// Compute the canonical 32-byte BLAKE3 hash of `data`.
#[must_use]
pub fn blake3_hash_bytes(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

/// Compute the canonical lowercase 64-hex [`Blake3Hex`] digest of `data`.
#[must_use]
pub fn blake3_hash(data: &[u8]) -> Blake3Hex {
    Blake3Hex::of_bytes(data)
}

/// Compute the canonical 32-byte keyed BLAKE3 MAC (`blake3::keyed_hash`) of `data`.
#[must_use]
pub fn blake3_keyed_hash_bytes(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    *blake3::keyed_hash(key, data).as_bytes()
}

/// Compute the canonical lowercase 64-hex [`Blake3Hex`] keyed BLAKE3 MAC of `data`.
#[must_use]
pub fn blake3_keyed_hash(key: &[u8; 32], data: &[u8]) -> Blake3Hex {
    Blake3Hex::from(blake3::keyed_hash(key, data))
}

/// Constant-time byte-slice equality with no early length return and `black_box` barrier.
#[must_use]
pub fn constant_time_eq_bytes(left: &[u8], right: &[u8]) -> bool {
    let len_diff = left.len() ^ right.len();
    let max_len = left.len().max(right.len());
    let mut diff = 0u8;
    for idx in 0..max_len {
        let a = left.get(idx).copied().unwrap_or(0);
        let b = right.get(idx).copied().unwrap_or(0);
        diff |= core::hint::black_box(a ^ b);
    }
    core::hint::black_box(diff) == 0 && core::hint::black_box(len_diff) == 0
}

/// Wipe sensitive bytes using `zeroize` plus compiler fence.
pub fn zeroize_bytes(bytes: &mut [u8]) {
    bytes.zeroize();
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

struct ZeroizingKey([u8; 32]);

impl Drop for ZeroizingKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

fn push_bytes(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(bytes);
}

fn push_str(buf: &mut Vec<u8>, text: &str) {
    push_bytes(buf, text.as_bytes());
}

fn push_u64(buf: &mut Vec<u8>, value: u64) {
    buf.extend_from_slice(&value.to_le_bytes());
}

fn push_flag(buf: &mut Vec<u8>, flag: bool) {
    buf.push(u8::from(flag));
}

fn push_opt_str(buf: &mut Vec<u8>, text: Option<&str>) {
    match text {
        None => buf.push(0u8),
        Some(value) => {
            buf.push(1u8);
            push_str(buf, value);
        }
    }
}

fn validate_identifier(field: &'static str, raw: &str) -> Result<(), AspenFabricError> {
    if raw.chars().any(char::is_control) || raw.bytes().any(|b| b.is_ascii_control()) {
        return Err(AspenFabricError::InvalidIdentifier {
            field,
            detail: "must not contain control characters".to_string(),
        });
    }
    if raw.is_empty() {
        return Err(AspenFabricError::InvalidIdentifier {
            field,
            detail: "must not be empty".to_string(),
        });
    }
    if raw.starts_with(char::is_whitespace) || raw.ends_with(char::is_whitespace) {
        return Err(AspenFabricError::InvalidIdentifier {
            field,
            detail: "must not have leading or trailing whitespace".to_string(),
        });
    }
    if raw.len() > MAX_IDENTIFIER_LEN {
        return Err(AspenFabricError::InvalidIdentifier {
            field,
            detail: format!(
                "exceeds maximum length of {MAX_IDENTIFIER_LEN} bytes (got {})",
                raw.len()
            ),
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 1. Iroh Peer Pinning & Verified Chunked BLAKE3 Blob Manifest
// ---------------------------------------------------------------------------

/// Validated canonical lowercase 64-character hexadecimal Ed25519 Iroh `EndpointId`.
///
/// Direct forgery fails to compile because the inner string is private:
///
/// ```compile_fail
/// use onix_ca_bao_core::aspen_fabric::IrohEndpointIdHex;
///
/// let _forged = IrohEndpointIdHex("not-a-valid-endpoint-id".to_string());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct IrohEndpointIdHex(String);

impl IrohEndpointIdHex {
    /// Validate and construct a canonical lowercase 64-hex Ed25519 Iroh `EndpointId`.
    pub fn parse(raw: impl Into<String>) -> Result<Self, AspenFabricError> {
        let candidate = raw.into();
        if candidate.chars().any(char::is_control) {
            return Err(AspenFabricError::InvalidIrohEndpointId {
                detail: "must not contain control characters".to_string(),
            });
        }
        if is_canonical_blake3_hex(&candidate) {
            Ok(Self(candidate))
        } else {
            Err(AspenFabricError::InvalidIrohEndpointId {
                detail: format!(
                    "expected 64 lowercase hex characters, got {} bytes",
                    candidate.len()
                ),
            })
        }
    }

    /// Construct from a 32-byte Ed25519 public key.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self(encode_blake3_hex(bytes))
    }

    /// Decode back into the raw 32-byte Ed25519 public key.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 32] {
        decode_blake3_hex("iroh_endpoint_id", &self.0).unwrap_or([0u8; 32])
    }

    /// Borrow the canonical lowercase 64-hex string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for IrohEndpointIdHex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for IrohEndpointIdHex {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for IrohEndpointIdHex {
    type Err = AspenFabricError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<String> for IrohEndpointIdHex {
    type Error = AspenFabricError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl TryFrom<&str> for IrohEndpointIdHex {
    type Error = AspenFabricError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl<'de> Deserialize<'de> for IrohEndpointIdHex {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

/// Unforgeable witness proving that a remote Iroh peer `EndpointId` passed [`IrohPeerPinPolicy`].
///
/// Direct forgery fails to compile because all fields are private:
///
/// ```compile_fail
/// use onix_ca_bao_core::aspen_fabric::{IrohEndpointIdHex, IrohPeerPinWitness};
///
/// let _forged = IrohPeerPinWitness {
///     peer: IrohEndpointIdHex::parse("0".repeat(64)).unwrap(),
///     explicit_allowlist_enforced: true,
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrohPeerPinWitness {
    peer: IrohEndpointIdHex,
    explicit_allowlist_enforced: bool,
}

impl IrohPeerPinWitness {
    /// Borrow the admitted peer `EndpointId`.
    #[must_use]
    pub fn peer(&self) -> &IrohEndpointIdHex {
        &self.peer
    }

    /// Return `true` when an explicit allowlist was enforced for admission.
    #[must_use]
    pub const fn explicit_allowlist_enforced(&self) -> bool {
        self.explicit_allowlist_enforced
    }
}

/// Fail-closed Ed25519 peer pinning allowlist policy for Iroh QUIC connections.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IrohPeerPinPolicy {
    pub allowed_peers: BTreeSet<IrohEndpointIdHex>,
    pub require_explicit_allowlist: bool,
}

impl IrohPeerPinPolicy {
    /// Construct a strict fail-closed policy requiring an explicit non-empty allowlist.
    #[must_use]
    pub fn strict(allowed_peers: BTreeSet<IrohEndpointIdHex>) -> Self {
        Self {
            allowed_peers,
            require_explicit_allowlist: true,
        }
    }

    /// Construct a policy that admits peers when no allowlist is configured, while still
    /// enforcing `allowed_peers` if any peers are added.
    #[must_use]
    pub fn open() -> Self {
        Self {
            allowed_peers: BTreeSet::new(),
            require_explicit_allowlist: false,
        }
    }

    /// Admit or reject a remote peer `EndpointId` fail-closed.
    pub fn admit_peer(
        &self,
        peer: &IrohEndpointIdHex,
    ) -> Result<IrohPeerPinWitness, AspenFabricError> {
        if self.require_explicit_allowlist {
            if self.allowed_peers.is_empty() {
                return Err(AspenFabricError::PeerAllowlistEmpty);
            }
            if !self.allowed_peers.contains(peer) {
                return Err(AspenFabricError::PeerNotAllowed { peer: peer.clone() });
            }
            return Ok(IrohPeerPinWitness {
                peer: peer.clone(),
                explicit_allowlist_enforced: true,
            });
        }
        if !self.allowed_peers.is_empty() && !self.allowed_peers.contains(peer) {
            return Err(AspenFabricError::PeerNotAllowed { peer: peer.clone() });
        }
        Ok(IrohPeerPinWitness {
            peer: peer.clone(),
            explicit_allowlist_enforced: !self.allowed_peers.is_empty(),
        })
    }
}

/// Metadata and BLAKE3 digest for a single chunk in an [`IrohBlobManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IrohBlobChunk {
    pub index: u64,
    pub byte_len: u64,
    pub chunk_digest: Blake3Hex,
}

/// Content-addressed chunked BLAKE3 blob manifest for verified Iroh streaming.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IrohBlobManifest {
    pub schema_version: String,
    pub chunk_size_bytes: u64,
    pub total_bytes: u64,
    pub chunks: Vec<IrohBlobChunk>,
    pub root_digest: Blake3Hex,
}

/// Unforgeable borrowed witness proving an [`IrohBlobManifest`] has passed structural
/// and Merkle root integrity verification, enabling O(1) per-chunk verification.
///
/// Direct forgery fails to compile because the inner reference is private:
///
/// ```compile_fail
/// use onix_ca_bao_core::aspen_fabric::{IrohBlobManifest, VerifiedBlobManifest};
///
/// fn forge<'a>(manifest: &'a IrohBlobManifest) -> VerifiedBlobManifest<'a> {
///     VerifiedBlobManifest { manifest }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedBlobManifest<'a> {
    manifest: &'a IrohBlobManifest,
}

impl<'a> VerifiedBlobManifest<'a> {
    /// Borrow the verified underlying [`IrohBlobManifest`].
    #[must_use]
    pub const fn manifest(&self) -> &'a IrohBlobManifest {
        self.manifest
    }

    /// Verify a single received chunk's index, byte length, and BLAKE3 digest in O(1) time.
    pub fn verify_chunk(
        &self,
        chunk_index: u64,
        chunk_bytes: &[u8],
    ) -> Result<(), AspenFabricError> {
        let pos = usize::try_from(chunk_index).map_err(|_| {
            AspenFabricError::BlobChunkIndexOutOfRange {
                index: chunk_index,
                chunk_count: self.manifest.chunks.len(),
            }
        })?;
        let chunk =
            self.manifest
                .chunks
                .get(pos)
                .ok_or(AspenFabricError::BlobChunkIndexOutOfRange {
                    index: chunk_index,
                    chunk_count: self.manifest.chunks.len(),
                })?;
        let actual_len_u64 = u64::try_from(chunk_bytes.len()).unwrap_or(u64::MAX);
        if actual_len_u64 != chunk.byte_len {
            return Err(AspenFabricError::BlobChunkLengthMismatch {
                index: chunk_index,
                expected: chunk.byte_len,
                actual: chunk_bytes.len(),
            });
        }
        let actual = blake3_hash(chunk_bytes);
        if actual != chunk.chunk_digest {
            return Err(AspenFabricError::BlobChunkDigestMismatch {
                index: chunk_index,
                expected: chunk.chunk_digest.clone(),
                actual,
            });
        }
        Ok(())
    }

    /// Verify a complete assembled payload against all verified manifest chunks in O(N) total time.
    pub fn verify_complete(&self, full_bytes: &[u8]) -> Result<(), AspenFabricError> {
        let full_len_u64 = u64::try_from(full_bytes.len()).unwrap_or(u64::MAX);
        if full_len_u64 != self.manifest.total_bytes {
            return Err(AspenFabricError::BlobTotalLengthMismatch {
                expected: self.manifest.total_bytes,
                actual: full_bytes.len(),
            });
        }
        let mut offset = 0usize;
        for chunk in &self.manifest.chunks {
            let chunk_len = usize::try_from(chunk.byte_len).map_err(|_| {
                AspenFabricError::BlobManifestCorrupted {
                    detail: format!("chunk {} byte_len overflows usize", chunk.index),
                }
            })?;
            let end = offset.checked_add(chunk_len).ok_or_else(|| {
                AspenFabricError::BlobManifestCorrupted {
                    detail: "chunk offset overflows usize".to_string(),
                }
            })?;
            let slice =
                full_bytes
                    .get(offset..end)
                    .ok_or(AspenFabricError::BlobTotalLengthMismatch {
                        expected: self.manifest.total_bytes,
                        actual: full_bytes.len(),
                    })?;
            self.verify_chunk(chunk.index, slice)?;
            offset = end;
        }
        Ok(())
    }
}

impl IrohBlobManifest {
    /// Build a verified chunked BLAKE3 blob manifest with the specified `chunk_size`.
    pub fn build_manifest(data: &[u8], chunk_size: usize) -> Result<Self, AspenFabricError> {
        validate_build_manifest_args(data, chunk_size)?;
        let chunk_count = data.len().div_ceil(chunk_size);
        let mut chunks = Vec::with_capacity(chunk_count);
        for (idx, slice) in data.chunks(chunk_size).enumerate() {
            chunks.push(IrohBlobChunk {
                index: u64::try_from(idx).unwrap_or(u64::MAX),
                byte_len: u64::try_from(slice.len()).unwrap_or(u64::MAX),
                chunk_digest: blake3_hash(slice),
            });
        }
        let chunk_size_bytes = u64::try_from(chunk_size).unwrap_or(u64::MAX);
        let total_bytes = u64::try_from(data.len()).unwrap_or(u64::MAX);
        let root_digest = compute_blob_root_digest(chunk_size_bytes, total_bytes, &chunks);
        Ok(Self {
            schema_version: ASPEN_IROH_BLOB_SCHEMA_V1.to_string(),
            chunk_size_bytes,
            total_bytes,
            chunks,
            root_digest,
        })
    }

    /// Build a verified chunked BLAKE3 blob manifest using [`DEFAULT_IROH_BLOB_CHUNK_SIZE`] (64 KiB).
    pub fn build_manifest_default(data: &[u8]) -> Result<Self, AspenFabricError> {
        Self::build_manifest(data, DEFAULT_IROH_BLOB_CHUNK_SIZE)
    }

    /// Verify internal structural bounds and Merkle root integrity of the manifest itself.
    pub fn verify_integrity(&self) -> Result<(), AspenFabricError> {
        self.validate_header()?;
        let sum_bytes = self.validate_chunks()?;
        if sum_bytes != self.total_bytes {
            return Err(AspenFabricError::BlobManifestCorrupted {
                detail: format!(
                    "sum of chunk lengths ({sum_bytes}) != total_bytes ({})",
                    self.total_bytes
                ),
            });
        }
        let expected_root =
            compute_blob_root_digest(self.chunk_size_bytes, self.total_bytes, &self.chunks);
        if expected_root != self.root_digest {
            return Err(AspenFabricError::BlobRootDigestMismatch {
                expected: expected_root,
                actual: self.root_digest.clone(),
            });
        }
        Ok(())
    }

    fn validate_header(&self) -> Result<(), AspenFabricError> {
        if self.schema_version != ASPEN_IROH_BLOB_SCHEMA_V1 {
            return Err(AspenFabricError::InvalidSchemaVersion {
                expected: ASPEN_IROH_BLOB_SCHEMA_V1,
                actual: self.schema_version.clone(),
            });
        }
        if self.chunk_size_bytes == 0 {
            return Err(AspenFabricError::InvalidChunkSize { chunk_size: 0 });
        }
        if self.chunks.is_empty() {
            return Err(AspenFabricError::BlobManifestCorrupted {
                detail: "blob manifest must contain at least one chunk".to_string(),
            });
        }
        if self.chunks.len() > MAX_IROH_BLOB_CHUNKS {
            return Err(AspenFabricError::BlobManifestCorrupted {
                detail: format!(
                    "blob chunk count ({}) exceeds maximum ({MAX_IROH_BLOB_CHUNKS})",
                    self.chunks.len()
                ),
            });
        }
        if self.total_bytes > MAX_IROH_SINGLE_BLOB_BYTES {
            return Err(AspenFabricError::BlobManifestCorrupted {
                detail: format!(
                    "blob total_bytes ({}) exceeds maximum ({MAX_IROH_SINGLE_BLOB_BYTES})",
                    self.total_bytes
                ),
            });
        }
        if self.chunks.len() > 1
            && self.chunk_size_bytes < u64::from(MIN_IROH_NON_FINAL_CHUNK_BYTES)
        {
            return Err(AspenFabricError::InvalidChunkSize {
                chunk_size: usize::try_from(self.chunk_size_bytes).unwrap_or(usize::MAX),
            });
        }
        Ok(())
    }

    fn validate_chunks(&self) -> Result<u64, AspenFabricError> {
        let mut sum_bytes = 0u64;
        let last_idx = self.chunks.len().saturating_sub(1);
        for (pos, chunk) in self.chunks.iter().enumerate() {
            let expected_idx = u64::try_from(pos).unwrap_or(u64::MAX);
            if chunk.index != expected_idx {
                return Err(AspenFabricError::BlobManifestCorrupted {
                    detail: format!(
                        "chunk at position {pos} has non-sequential index {}",
                        chunk.index
                    ),
                });
            }
            if chunk.byte_len == 0 || chunk.byte_len > self.chunk_size_bytes {
                return Err(AspenFabricError::BlobManifestCorrupted {
                    detail: format!(
                        "chunk {} has invalid byte_len {} for chunk_size_bytes {}",
                        chunk.index, chunk.byte_len, self.chunk_size_bytes
                    ),
                });
            }
            if pos < last_idx && chunk.byte_len != self.chunk_size_bytes {
                return Err(AspenFabricError::BlobManifestCorrupted {
                    detail: format!(
                        "non-final chunk {} has short byte_len {} (expected {})",
                        chunk.index, chunk.byte_len, self.chunk_size_bytes
                    ),
                });
            }
            sum_bytes = sum_bytes.checked_add(chunk.byte_len).ok_or_else(|| {
                AspenFabricError::BlobManifestCorrupted {
                    detail: "chunk lengths overflow u64".to_string(),
                }
            })?;
        }
        Ok(sum_bytes)
    }

    /// Verify manifest integrity once and return a [`VerifiedBlobManifest`] witness for O(1)
    /// per-chunk verification.
    pub fn verify_manifest(&self) -> Result<VerifiedBlobManifest<'_>, AspenFabricError> {
        self.verify_integrity()?;
        Ok(VerifiedBlobManifest { manifest: self })
    }

    /// Verify a single received chunk's index, byte length, and BLAKE3 digest fail-closed.
    pub fn verify_chunk(&self, index: u64, bytes: &[u8]) -> Result<(), AspenFabricError> {
        self.verify_manifest()?.verify_chunk(index, bytes)
    }

    /// Verify an assembled payload against the entire manifest and its Merkle root digest.
    pub fn verify_complete(&self, assembled: &[u8]) -> Result<(), AspenFabricError> {
        self.verify_manifest()?.verify_complete(assembled)
    }
}

fn validate_build_manifest_args(data: &[u8], chunk_size: usize) -> Result<(), AspenFabricError> {
    if chunk_size == 0 {
        return Err(AspenFabricError::InvalidChunkSize { chunk_size });
    }
    if data.is_empty() {
        return Err(AspenFabricError::BlobManifestCorrupted {
            detail: "blob manifest must contain at least one chunk".to_string(),
        });
    }
    let total_bytes = u64::try_from(data.len()).unwrap_or(u64::MAX);
    if total_bytes > MAX_IROH_SINGLE_BLOB_BYTES {
        return Err(AspenFabricError::BlobManifestCorrupted {
            detail: format!(
                "blob total_bytes ({total_bytes}) exceeds maximum ({MAX_IROH_SINGLE_BLOB_BYTES})"
            ),
        });
    }
    let chunk_count = data.len().div_ceil(chunk_size);
    if chunk_count > MAX_IROH_BLOB_CHUNKS {
        return Err(AspenFabricError::BlobManifestCorrupted {
            detail: format!(
                "blob chunk count ({chunk_count}) exceeds maximum ({MAX_IROH_BLOB_CHUNKS})"
            ),
        });
    }
    if chunk_count > 1 && chunk_size < MIN_IROH_NON_FINAL_CHUNK_BYTES as usize {
        return Err(AspenFabricError::InvalidChunkSize { chunk_size });
    }
    Ok(())
}

fn compute_blob_root_digest(
    chunk_size_bytes: u64,
    total_bytes: u64,
    chunks: &[IrohBlobChunk],
) -> Blake3Hex {
    let tree_root: [u8; 32] = if chunks.is_empty() {
        [0u8; 32]
    } else {
        let mut level: Vec<[u8; 32]> = chunks.iter().map(hash_blob_chunk_leaf).collect();
        while level.len() > 1 {
            level = fold_blob_level(&level);
        }
        level.first().copied().unwrap_or([0u8; 32])
    };
    let mut root = Vec::with_capacity(128);
    push_str(&mut root, "aspen.iroh-blob.root.v1");
    push_str(&mut root, ASPEN_IROH_BLOB_SCHEMA_V1);
    push_u64(&mut root, chunk_size_bytes);
    push_u64(&mut root, total_bytes);
    push_u64(&mut root, u64::try_from(chunks.len()).unwrap_or(u64::MAX));
    push_bytes(&mut root, &tree_root);
    blake3_hash(&root)
}

fn hash_blob_chunk_leaf(chunk: &IrohBlobChunk) -> [u8; 32] {
    let mut leaf = Vec::with_capacity(96);
    push_str(&mut leaf, "aspen.iroh-blob.leaf.v1");
    push_u64(&mut leaf, chunk.index);
    push_u64(&mut leaf, chunk.byte_len);
    push_str(&mut leaf, chunk.chunk_digest.as_str());
    blake3_hash_bytes(&leaf)
}

fn fold_blob_level(level: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let mut next = Vec::with_capacity(level.len().div_ceil(2));
    let (pairs, remainder) = level.as_chunks::<2>();
    for pair in pairs {
        let mut node = Vec::with_capacity(96);
        push_str(&mut node, "aspen.iroh-blob.node.v1");
        push_bytes(&mut node, &pair[0]);
        push_bytes(&mut node, &pair[1]);
        next.push(blake3_hash_bytes(&node));
    }
    if let Some(unpaired) = remainder.first() {
        next.push(*unpaired);
    }
    next
}

// ---------------------------------------------------------------------------
// 2. Verifiable Zero-Retention PII Purge Receipt
// ---------------------------------------------------------------------------

/// Record of a single raw PII blob evicted during zero-retention cleanup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PiiPurgeEntry {
    pub blob_digest: Blake3Hex,
    pub byte_len: u64,
    pub purged_at_unix: u64,
    pub verified_absent: bool,
}

/// Unforgeable witness proving that a [`PiiPurgeReceipt`] is untampered, non-empty, and
/// every raw PII blob entry has `verified_absent == true`.
///
/// Direct forgery fails to compile because all fields are private:
///
/// ```compile_fail
/// use onix_ca_bao_core::aspen_fabric::{Blake3Hex, RetentionPurgeWitness};
///
/// let _forged = RetentionPurgeWitness {
///     run_id: "run-1".to_string(),
///     retained_audit_digest: Blake3Hex::parse("a".repeat(64)).unwrap(),
///     purged_blob_count: 1,
///     total_bytes_purged: 1024,
///     receipt_digest: Blake3Hex::parse("b".repeat(64)).unwrap(),
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionPurgeWitness {
    run_id: String,
    retained_audit_digest: Blake3Hex,
    purged_blob_count: usize,
    total_bytes_purged: u64,
    receipt_digest: Blake3Hex,
}

impl RetentionPurgeWitness {
    /// Borrow the verified run identifier.
    #[must_use]
    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    /// Borrow the digest of the retained non-PII audit artifact.
    #[must_use]
    pub fn retained_audit_digest(&self) -> &Blake3Hex {
        &self.retained_audit_digest
    }

    /// Return the count of distinct raw PII blobs verified absent.
    #[must_use]
    pub const fn purged_blob_count(&self) -> usize {
        self.purged_blob_count
    }

    /// Return the total number of purged bytes across all entries.
    #[must_use]
    pub const fn total_bytes_purged(&self) -> u64 {
        self.total_bytes_purged
    }

    /// Borrow the canonical receipt digest.
    #[must_use]
    pub fn receipt_digest(&self) -> &Blake3Hex {
        &self.receipt_digest
    }
}

/// Cryptographically sealed receipt attesting to zero-retention eviction of raw PII blobs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PiiPurgeReceipt {
    pub schema_version: String,
    pub run_id: String,
    pub retained_audit_digest: Blake3Hex,
    pub entries: Vec<PiiPurgeEntry>,
    pub all_raw_blobs_purged: bool,
    pub receipt_digest: Blake3Hex,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation_mac: Option<Blake3Hex>,
}

impl PiiPurgeReceipt {
    /// Seal a purge receipt over the given purge entries and retained audit digest.
    ///
    /// Rejects duplicate `blob_digest` entries and byte-count overflow fail-closed.
    pub fn seal(
        run_id: impl Into<String>,
        retained_audit_digest: Blake3Hex,
        entries: Vec<PiiPurgeEntry>,
    ) -> Result<Self, AspenFabricError> {
        let run_id = run_id.into();
        validate_identifier("run_id", &run_id)?;
        let _ = validate_purge_entries_unique_and_sum(&entries)?;
        let all_raw_blobs_purged =
            !entries.is_empty() && entries.iter().all(|entry| entry.verified_absent);
        let receipt_digest = compute_purge_receipt_digest(
            &run_id,
            &retained_audit_digest,
            &entries,
            all_raw_blobs_purged,
        );
        Ok(Self {
            schema_version: ASPEN_RETENTION_PURGE_SCHEMA_V1.to_string(),
            run_id,
            retained_audit_digest,
            entries,
            all_raw_blobs_purged,
            receipt_digest,
            attestation_mac: None,
        })
    }

    /// Seal a keyed-BLAKE3 authenticated purge receipt bound to `root_key`.
    pub fn seal_authenticated(
        run_id: impl Into<String>,
        retained_audit_digest: Blake3Hex,
        entries: Vec<PiiPurgeEntry>,
        root_key: &[u8; 32],
    ) -> Result<Self, AspenFabricError> {
        let mut receipt = Self::seal(run_id, retained_audit_digest, entries)?;
        receipt.attestation_mac = Some(compute_purge_attestation_mac(
            root_key,
            &receipt.receipt_digest,
        ));
        Ok(receipt)
    }

    /// Verify zero-retention completion fail-closed.
    pub fn verify_zero_retention(&self) -> Result<RetentionPurgeWitness, AspenFabricError> {
        if self.schema_version != ASPEN_RETENTION_PURGE_SCHEMA_V1 {
            return Err(AspenFabricError::InvalidSchemaVersion {
                expected: ASPEN_RETENTION_PURGE_SCHEMA_V1,
                actual: self.schema_version.clone(),
            });
        }
        validate_identifier("run_id", &self.run_id)?;
        let expected_digest = compute_purge_receipt_digest(
            &self.run_id,
            &self.retained_audit_digest,
            &self.entries,
            self.all_raw_blobs_purged,
        );
        if expected_digest != self.receipt_digest {
            return Err(AspenFabricError::RetentionPurgeDigestMismatch {
                expected: expected_digest,
                actual: self.receipt_digest.clone(),
            });
        }
        if self.entries.is_empty() {
            return Err(AspenFabricError::RetentionPurgeEmpty);
        }
        let total_bytes_purged = validate_purge_entries_verified(&self.entries)?;
        if !self.all_raw_blobs_purged {
            return Err(AspenFabricError::RetentionPurgeFlagFalse);
        }
        Ok(RetentionPurgeWitness {
            run_id: self.run_id.clone(),
            retained_audit_digest: self.retained_audit_digest.clone(),
            purged_blob_count: self.entries.len(),
            total_bytes_purged,
            receipt_digest: self.receipt_digest.clone(),
        })
    }

    /// Verify both zero-retention completion and the keyed BLAKE3 `attestation_mac` against
    /// `root_key` in constant time, failing closed when missing or invalid.
    pub fn verify_authenticated(
        &self,
        root_key: &[u8; 32],
    ) -> Result<RetentionPurgeWitness, AspenFabricError> {
        let witness = self.verify_zero_retention()?;
        let actual_mac = self
            .attestation_mac
            .as_ref()
            .ok_or(AspenFabricError::RetentionPurgeAttestationFailed)?;
        let expected_mac = compute_purge_attestation_mac(root_key, &self.receipt_digest);
        if !constant_time_eq_bytes(
            expected_mac.as_str().as_bytes(),
            actual_mac.as_str().as_bytes(),
        ) {
            return Err(AspenFabricError::RetentionPurgeAttestationFailed);
        }
        Ok(witness)
    }
}

fn validate_purge_entries_unique_and_sum(
    entries: &[PiiPurgeEntry],
) -> Result<u64, AspenFabricError> {
    let mut seen = BTreeSet::new();
    let mut total_bytes = 0u64;
    for entry in entries {
        if !seen.insert(&entry.blob_digest) {
            return Err(AspenFabricError::RetentionPurgeDuplicateBlob {
                blob_digest: entry.blob_digest.clone(),
            });
        }
        total_bytes = total_bytes
            .checked_add(entry.byte_len)
            .ok_or(AspenFabricError::RetentionPurgeBytesOverflow)?;
    }
    Ok(total_bytes)
}

fn validate_purge_entries_verified(entries: &[PiiPurgeEntry]) -> Result<u64, AspenFabricError> {
    let mut seen = BTreeSet::new();
    let mut total_bytes = 0u64;
    for entry in entries {
        if !seen.insert(&entry.blob_digest) {
            return Err(AspenFabricError::RetentionPurgeDuplicateBlob {
                blob_digest: entry.blob_digest.clone(),
            });
        }
        if !entry.verified_absent {
            return Err(AspenFabricError::RetentionPurgeIncomplete {
                blob_digest: entry.blob_digest.clone(),
            });
        }
        total_bytes = total_bytes
            .checked_add(entry.byte_len)
            .ok_or(AspenFabricError::RetentionPurgeBytesOverflow)?;
    }
    Ok(total_bytes)
}

fn compute_purge_attestation_mac(root_key: &[u8; 32], receipt_digest: &Blake3Hex) -> Blake3Hex {
    const DOMAIN: &[u8] = b"aspen.retention-purge-attestation.v1\0";
    let digest_bytes = receipt_digest.as_str().as_bytes();
    let mut buf = Vec::with_capacity(DOMAIN.len() + digest_bytes.len());
    buf.extend_from_slice(DOMAIN);
    buf.extend_from_slice(digest_bytes);
    blake3_keyed_hash(root_key, &buf)
}

fn compute_purge_receipt_digest(
    run_id: &str,
    retained_audit_digest: &Blake3Hex,
    entries: &[PiiPurgeEntry],
    all_raw_blobs_purged: bool,
) -> Blake3Hex {
    let mut buf = Vec::with_capacity(192 + entries.len() * 96);
    push_str(&mut buf, "aspen.retention-purge.v1");
    push_str(&mut buf, ASPEN_RETENTION_PURGE_SCHEMA_V1);
    push_str(&mut buf, run_id);
    push_str(&mut buf, retained_audit_digest.as_str());
    push_flag(&mut buf, all_raw_blobs_purged);
    push_u64(&mut buf, u64::try_from(entries.len()).unwrap_or(u64::MAX));
    for entry in entries {
        push_str(&mut buf, entry.blob_digest.as_str());
        push_u64(&mut buf, entry.byte_len);
        push_u64(&mut buf, entry.purged_at_unix);
        push_flag(&mut buf, entry.verified_absent);
    }
    blake3_hash(&buf)
}

// ---------------------------------------------------------------------------
// 3. Attenuable Single-Tag Macaroon UCAN Capability Chain
// ---------------------------------------------------------------------------

/// Action scope governed by an [`AspenCapabilityChain`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AspenActionScope {
    ReadOnly,
    DiffRedacted,
    HygienePreflight,
    BlobRead,
    BlobWrite,
    WorldBranch,
    BulkLoadPrepare,
    BulkLoadApply,
    RetentionPurge,
    WasmExtensionAdmit,
    ShareRoomRead,
    ShareRoomEdit,
    TwinControl,
}

impl AspenActionScope {
    /// Canonical lowercase `snake_case` wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::DiffRedacted => "diff_redacted",
            Self::HygienePreflight => "hygiene_preflight",
            Self::BlobRead => "blob_read",
            Self::BlobWrite => "blob_write",
            Self::WorldBranch => "world_branch",
            Self::BulkLoadPrepare => "bulk_load_prepare",
            Self::BulkLoadApply => "bulk_load_apply",
            Self::RetentionPurge => "retention_purge",
            Self::WasmExtensionAdmit => "wasm_extension_admit",
            Self::ShareRoomRead => "share_room_read",
            Self::ShareRoomEdit => "share_room_edit",
            Self::TwinControl => "twin_control",
        }
    }

    /// Parse a `snake_case` or kebab-case action scope name fail-closed.
    pub fn parse(raw: &str) -> Result<Self, AspenFabricError> {
        validate_identifier("action_scope", raw)?;
        let normalized = raw.to_ascii_lowercase().replace('-', "_");
        match normalized.as_str() {
            "read_only" => Ok(Self::ReadOnly),
            "diff_redacted" => Ok(Self::DiffRedacted),
            "hygiene_preflight" => Ok(Self::HygienePreflight),
            "blob_read" => Ok(Self::BlobRead),
            "blob_write" => Ok(Self::BlobWrite),
            "world_branch" => Ok(Self::WorldBranch),
            "bulk_load_prepare" => Ok(Self::BulkLoadPrepare),
            "bulk_load_apply" => Ok(Self::BulkLoadApply),
            "retention_purge" => Ok(Self::RetentionPurge),
            "wasm_extension_admit" => Ok(Self::WasmExtensionAdmit),
            "share_room_read" => Ok(Self::ShareRoomRead),
            "share_room_edit" => Ok(Self::ShareRoomEdit),
            "twin_control" => Ok(Self::TwinControl),
            other => Err(AspenFabricError::InvalidIdentifier {
                field: "action_scope",
                detail: format!("unknown AspenActionScope `{other}`"),
            }),
        }
    }
}

/// Domain enum expressing whether a verified capability request requires `allow_replace_all`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplaceAllRequirement {
    /// Operation does not perform a replace-all overwrite.
    NotRequired,
    /// Operation performs a replace-all overwrite and requires an explicit grant.
    Required,
}

impl ReplaceAllRequirement {
    /// Return `true` when replace-all authorization is required.
    #[must_use]
    pub const fn is_required(self) -> bool {
        matches!(self, Self::Required)
    }
}

impl From<bool> for ReplaceAllRequirement {
    fn from(value: bool) -> Self {
        if value {
            Self::Required
        } else {
            Self::NotRequired
        }
    }
}

/// Parameters for minting the root link of an [`AspenCapabilityChain`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AspenRootGrantSpec {
    pub issuer: String,
    pub audience: String,
    pub tenant_or_scope: String,
    pub allowed_actions: BTreeSet<AspenActionScope>,
    pub allowed_operations: BTreeSet<String>,
    pub max_records: u64,
    pub allow_replace_all: bool,
    pub not_before_unix: u64,
    pub expires_at_unix: u64,
}

/// Parameters for attenuating (strictly narrowing) an existing [`AspenCapabilityChain`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AspenAttenuationSpec {
    pub audience: String,
    pub allowed_actions: BTreeSet<AspenActionScope>,
    pub allowed_operations: BTreeSet<String>,
    pub max_records: u64,
    pub allow_replace_all: bool,
    pub not_before_unix: u64,
    pub expires_at_unix: u64,
}

/// A single cryptographically linked grant in an [`AspenCapabilityChain`].
///
/// Intermediate grants intentionally carry NO per-grant MAC tag; only the chain's terminal
/// [`AspenCapabilityChain::tail_mac`] is transmitted (single-tag Macaroon construction).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AspenCapabilityGrant {
    pub issuer: String,
    pub audience: String,
    pub tenant_or_scope: String,
    pub allowed_actions: BTreeSet<AspenActionScope>,
    pub allowed_operations: BTreeSet<String>,
    pub max_records: u64,
    pub allow_replace_all: bool,
    pub not_before_unix: u64,
    pub expires_at_unix: u64,
    pub parent_digest: Option<Blake3Hex>,
    pub grant_digest: Blake3Hex,
}

/// Structured verification options for [`AspenCapabilityChain::verify_with_options`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapabilityVerifyOptions<'a> {
    pub expected_tenant_or_scope: Option<&'a str>,
    pub expected_audience: Option<&'a str>,
    pub required_action: AspenActionScope,
    pub required_operation: Option<&'a str>,
    pub record_count: u64,
    pub replace_all: ReplaceAllRequirement,
    pub now_unix: u64,
}

impl<'a> CapabilityVerifyOptions<'a> {
    /// Construct verification options for `required_action` at `now_unix` with conservative defaults.
    #[must_use]
    pub const fn new(required_action: AspenActionScope, now_unix: u64) -> Self {
        Self {
            expected_tenant_or_scope: None,
            expected_audience: None,
            required_action,
            required_operation: None,
            record_count: 0,
            replace_all: ReplaceAllRequirement::NotRequired,
            now_unix,
        }
    }

    /// Require an exact `tenant_or_scope` match on the leaf grant.
    #[must_use]
    pub const fn with_tenant_or_scope(mut self, scope: &'a str) -> Self {
        self.expected_tenant_or_scope = Some(scope);
        self
    }

    /// Require an exact leaf `audience` match.
    #[must_use]
    pub const fn with_audience(mut self, audience: &'a str) -> Self {
        self.expected_audience = Some(audience);
        self
    }

    /// Require authorization for a specific operation name.
    #[must_use]
    pub const fn with_operation(mut self, operation: &'a str) -> Self {
        self.required_operation = Some(operation);
        self
    }

    /// Set the requested record count checked against leaf `max_records`.
    #[must_use]
    pub const fn with_record_count(mut self, record_count: u64) -> Self {
        self.record_count = record_count;
        self
    }

    /// Set whether replace-all authorization is required.
    #[must_use]
    pub const fn with_replace_all(mut self, replace_all: ReplaceAllRequirement) -> Self {
        self.replace_all = replace_all;
        self
    }
}

/// Unforgeable witness proving that an [`AspenCapabilityChain`] passed full cryptographic
/// linkage, keyed-BLAKE3 single-tag Macaroon MAC, monotonic attenuation, time-window,
/// and authorization checks.
///
/// Direct forgery fails to compile because all fields are private:
///
/// ```compile_fail
/// use std::collections::BTreeSet;
/// use onix_ca_bao_core::aspen_fabric::{AspenActionScope, AspenCapabilityWitness, Blake3Hex};
///
/// let _forged = AspenCapabilityWitness {
///     tenant_or_scope: "tenant-a".to_string(),
///     leaf_issuer: "root".to_string(),
///     leaf_audience: "agent".to_string(),
///     leaf_grant_digest: Blake3Hex::parse("a".repeat(64)).unwrap(),
///     verified_action: AspenActionScope::BulkLoadApply,
///     verified_operation: None,
///     allowed_actions: BTreeSet::new(),
///     allowed_operations: BTreeSet::new(),
///     max_records: 100,
///     allow_replace_all: true,
///     expires_at_unix: 9999,
///     chain_len: 1,
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AspenCapabilityWitness {
    tenant_or_scope: String,
    leaf_issuer: String,
    leaf_audience: String,
    leaf_grant_digest: Blake3Hex,
    verified_action: AspenActionScope,
    verified_operation: Option<String>,
    allowed_actions: BTreeSet<AspenActionScope>,
    allowed_operations: BTreeSet<String>,
    max_records: u64,
    allow_replace_all: bool,
    expires_at_unix: u64,
    chain_len: usize,
}

impl AspenCapabilityWitness {
    #[must_use]
    pub fn tenant_or_scope(&self) -> &str {
        &self.tenant_or_scope
    }

    #[must_use]
    pub fn leaf_issuer(&self) -> &str {
        &self.leaf_issuer
    }

    #[must_use]
    pub fn leaf_audience(&self) -> &str {
        &self.leaf_audience
    }

    #[must_use]
    pub fn leaf_grant_digest(&self) -> &Blake3Hex {
        &self.leaf_grant_digest
    }

    #[must_use]
    pub const fn verified_action(&self) -> AspenActionScope {
        self.verified_action
    }

    #[must_use]
    pub fn verified_operation(&self) -> Option<&str> {
        self.verified_operation.as_deref()
    }

    #[must_use]
    pub fn allowed_actions(&self) -> &BTreeSet<AspenActionScope> {
        &self.allowed_actions
    }

    #[must_use]
    pub fn allows_action(&self, action: AspenActionScope) -> bool {
        self.allowed_actions.contains(&action)
    }

    #[must_use]
    pub fn allowed_operations(&self) -> &BTreeSet<String> {
        &self.allowed_operations
    }

    #[must_use]
    pub fn allows_operation(&self, operation: &str) -> bool {
        self.allowed_operations.is_empty() || self.allowed_operations.contains(operation)
    }

    #[must_use]
    pub const fn max_records(&self) -> u64 {
        self.max_records
    }

    #[must_use]
    pub const fn allow_replace_all(&self) -> bool {
        self.allow_replace_all
    }

    #[must_use]
    pub const fn expires_at_unix(&self) -> u64 {
        self.expires_at_unix
    }

    #[must_use]
    pub const fn chain_len(&self) -> usize {
        self.chain_len
    }
}

/// Ordered chain of root + attenuated [`AspenCapabilityGrant`] links sealed with a single
/// Macaroon-style folded keyed BLAKE3 `tail_mac`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AspenCapabilityChain {
    pub schema_version: String,
    pub grants: Vec<AspenCapabilityGrant>,
    pub tail_mac: Blake3Hex,
}

struct GrantDigestInput<'a> {
    issuer: &'a str,
    audience: &'a str,
    tenant_or_scope: &'a str,
    allowed_actions: &'a BTreeSet<AspenActionScope>,
    allowed_operations: &'a BTreeSet<String>,
    max_records: u64,
    allow_replace_all: bool,
    not_before_unix: u64,
    expires_at_unix: u64,
    parent_digest: Option<&'a Blake3Hex>,
}

struct AttenuationCheckInput<'a> {
    issuer: &'a str,
    audience: &'a str,
    tenant_or_scope: &'a str,
    allowed_actions: &'a BTreeSet<AspenActionScope>,
    allowed_operations: &'a BTreeSet<String>,
    max_records: u64,
    allow_replace_all: bool,
    not_before_unix: u64,
    expires_at_unix: u64,
}

impl AspenCapabilityChain {
    /// Mint a new single-link root capability chain sealed with `root_key`.
    pub fn mint_root(
        root_key: &[u8; 32],
        spec: AspenRootGrantSpec,
    ) -> Result<Self, AspenFabricError> {
        validate_identifier("issuer", &spec.issuer)?;
        validate_identifier("audience", &spec.audience)?;
        validate_identifier("tenant_or_scope", &spec.tenant_or_scope)?;
        for op in &spec.allowed_operations {
            validate_identifier("allowed_operations", op)?;
        }
        if spec.not_before_unix > spec.expires_at_unix {
            return Err(AspenFabricError::InvalidTimeWindow {
                not_before_unix: spec.not_before_unix,
                expires_at_unix: spec.expires_at_unix,
            });
        }
        let grant_digest = compute_grant_digest(&GrantDigestInput {
            issuer: &spec.issuer,
            audience: &spec.audience,
            tenant_or_scope: &spec.tenant_or_scope,
            allowed_actions: &spec.allowed_actions,
            allowed_operations: &spec.allowed_operations,
            max_records: spec.max_records,
            allow_replace_all: spec.allow_replace_all,
            not_before_unix: spec.not_before_unix,
            expires_at_unix: spec.expires_at_unix,
            parent_digest: None,
        });
        let tail_mac = compute_grant_mac(root_key, None, &grant_digest);
        let grant = AspenCapabilityGrant {
            issuer: spec.issuer,
            audience: spec.audience,
            tenant_or_scope: spec.tenant_or_scope,
            allowed_actions: spec.allowed_actions,
            allowed_operations: spec.allowed_operations,
            max_records: spec.max_records,
            allow_replace_all: spec.allow_replace_all,
            not_before_unix: spec.not_before_unix,
            expires_at_unix: spec.expires_at_unix,
            parent_digest: None,
            grant_digest,
        };
        Ok(Self {
            schema_version: ASPEN_CAPABILITY_SCHEMA_V1.to_string(),
            grants: vec![grant],
            tail_mac,
        })
    }

    fn validate_attenuation_request(
        &self,
        spec: &AspenAttenuationSpec,
    ) -> Result<&AspenCapabilityGrant, AspenFabricError> {
        if self.schema_version != ASPEN_CAPABILITY_SCHEMA_V1 {
            return Err(AspenFabricError::InvalidSchemaVersion {
                expected: ASPEN_CAPABILITY_SCHEMA_V1,
                actual: self.schema_version.clone(),
            });
        }
        let parent = self
            .grants
            .last()
            .ok_or(AspenFabricError::EmptyCapabilityChain)?;
        if self.grants.len() >= MAX_CAPABILITY_CHAIN_DEPTH {
            return Err(AspenFabricError::CapabilityChainTooDeep {
                depth: self.grants.len().saturating_add(1),
                max_depth: MAX_CAPABILITY_CHAIN_DEPTH,
            });
        }
        validate_identifier("audience", &spec.audience)?;
        for op in &spec.allowed_operations {
            validate_identifier("allowed_operations", op)?;
        }
        if spec.not_before_unix > spec.expires_at_unix {
            return Err(AspenFabricError::InvalidTimeWindow {
                not_before_unix: spec.not_before_unix,
                expires_at_unix: spec.expires_at_unix,
            });
        }
        check_monotonic_attenuation(
            self.grants.len(),
            parent,
            &AttenuationCheckInput {
                issuer: &parent.audience,
                audience: &spec.audience,
                tenant_or_scope: &parent.tenant_or_scope,
                allowed_actions: &spec.allowed_actions,
                allowed_operations: &spec.allowed_operations,
                max_records: spec.max_records,
                allow_replace_all: spec.allow_replace_all,
                not_before_unix: spec.not_before_unix,
                expires_at_unix: spec.expires_at_unix,
            },
        )?;
        Ok(parent)
    }

    /// Derive a strictly attenuated child chain offline without requiring the root key.
    pub fn attenuate(&self, spec: AspenAttenuationSpec) -> Result<Self, AspenFabricError> {
        let parent = self.validate_attenuation_request(&spec)?;
        let prev_index = self.grants.len().saturating_sub(1);
        let prev_mac = ZeroizingKey(
            decode_blake3_hex("tail_mac", self.tail_mac.as_str()).map_err(|_| {
                AspenFabricError::CapabilityMacVerificationFailed { index: prev_index }
            })?,
        );
        let grant_digest = compute_grant_digest(&GrantDigestInput {
            issuer: &parent.audience,
            audience: &spec.audience,
            tenant_or_scope: &parent.tenant_or_scope,
            allowed_actions: &spec.allowed_actions,
            allowed_operations: &spec.allowed_operations,
            max_records: spec.max_records,
            allow_replace_all: spec.allow_replace_all,
            not_before_unix: spec.not_before_unix,
            expires_at_unix: spec.expires_at_unix,
            parent_digest: Some(&parent.grant_digest),
        });
        let next_tail_mac =
            compute_grant_mac(&prev_mac.0, Some(&parent.grant_digest), &grant_digest);
        drop(prev_mac);
        let child = AspenCapabilityGrant {
            issuer: parent.audience.clone(),
            audience: spec.audience,
            tenant_or_scope: parent.tenant_or_scope.clone(),
            allowed_actions: spec.allowed_actions,
            allowed_operations: spec.allowed_operations,
            max_records: spec.max_records,
            allow_replace_all: spec.allow_replace_all,
            not_before_unix: spec.not_before_unix,
            expires_at_unix: spec.expires_at_unix,
            parent_digest: Some(parent.grant_digest.clone()),
            grant_digest,
        };
        let mut grants = self.grants.clone();
        grants.push(child);
        Ok(Self {
            schema_version: self.schema_version.clone(),
            grants,
            tail_mac: next_tail_mac,
        })
    }

    /// Borrow the terminal (most attenuated) grant in the chain.
    #[must_use]
    pub fn leaf(&self) -> Option<&AspenCapabilityGrant> {
        self.grants.last()
    }

    /// Return the first grant audience in the chain that parses as a canonical 64-hex
    /// [`IrohEndpointIdHex`], if any.
    #[must_use]
    pub fn pinned_peer_audience(&self) -> Option<&str> {
        self.grants
            .iter()
            .map(|grant| grant.audience.as_str())
            .find(|aud| IrohEndpointIdHex::parse(*aud).is_ok())
    }

    /// Verify the entire capability chain against `root_key` and explicit [`CapabilityVerifyOptions`].
    pub fn verify_with_options(
        &self,
        root_key: &[u8; 32],
        opts: &CapabilityVerifyOptions<'_>,
    ) -> Result<AspenCapabilityWitness, AspenFabricError> {
        if self.schema_version != ASPEN_CAPABILITY_SCHEMA_V1 {
            return Err(AspenFabricError::InvalidSchemaVersion {
                expected: ASPEN_CAPABILITY_SCHEMA_V1,
                actual: self.schema_version.clone(),
            });
        }
        if self.grants.is_empty() {
            return Err(AspenFabricError::EmptyCapabilityChain);
        }
        if self.grants.len() > MAX_CAPABILITY_CHAIN_DEPTH {
            return Err(AspenFabricError::CapabilityChainTooDeep {
                depth: self.grants.len(),
                max_depth: MAX_CAPABILITY_CHAIN_DEPTH,
            });
        }
        if let Some(expected_scope) = opts.expected_tenant_or_scope {
            validate_identifier("expected_tenant_or_scope", expected_scope)?;
        }
        if let Some(expected_audience) = opts.expected_audience {
            validate_identifier("expected_audience", expected_audience)?;
        }
        let tail_index = self.grants.len().saturating_sub(1);
        let tail_mac_bytes = ZeroizingKey(
            decode_blake3_hex("tail_mac", self.tail_mac.as_str()).map_err(|_| {
                AspenFabricError::CapabilityMacVerificationFailed { index: tail_index }
            })?,
        );
        let (leaf, computed_tail_mac) = self.fold_and_validate_grants(root_key)?;
        if !constant_time_eq_bytes(&computed_tail_mac.0, &tail_mac_bytes.0) {
            return Err(AspenFabricError::CapabilityMacVerificationFailed { index: tail_index });
        }
        self.verify_leaf_authorization(leaf, opts)
    }

    fn validate_grant_link<'a>(
        index: usize,
        grant: &'a AspenCapabilityGrant,
        prev_grant: Option<&'a AspenCapabilityGrant>,
    ) -> Result<Option<&'a Blake3Hex>, AspenFabricError> {
        validate_identifier("issuer", &grant.issuer)?;
        validate_identifier("audience", &grant.audience)?;
        validate_identifier("tenant_or_scope", &grant.tenant_or_scope)?;
        for op in &grant.allowed_operations {
            validate_identifier("allowed_operations", op)?;
        }
        if grant.not_before_unix > grant.expires_at_unix {
            return Err(AspenFabricError::InvalidTimeWindow {
                not_before_unix: grant.not_before_unix,
                expires_at_unix: grant.expires_at_unix,
            });
        }
        let Some(parent) = prev_grant else {
            if grant.parent_digest.is_some() {
                return Err(AspenFabricError::CapabilityParentLinkMismatch {
                    index,
                    detail: "root grant must not specify parent_digest".to_string(),
                });
            }
            return Ok(None);
        };
        match &grant.parent_digest {
            Some(parent_digest) if parent_digest == &parent.grant_digest => {}
            Some(_) => {
                return Err(AspenFabricError::CapabilityParentLinkMismatch {
                    index,
                    detail: "parent_digest does not match previous grant_digest".to_string(),
                });
            }
            None => {
                return Err(AspenFabricError::CapabilityParentLinkMismatch {
                    index,
                    detail: "attenuated grant must specify parent_digest".to_string(),
                });
            }
        }
        check_monotonic_attenuation(
            index,
            parent,
            &AttenuationCheckInput {
                issuer: &grant.issuer,
                audience: &grant.audience,
                tenant_or_scope: &grant.tenant_or_scope,
                allowed_actions: &grant.allowed_actions,
                allowed_operations: &grant.allowed_operations,
                max_records: grant.max_records,
                allow_replace_all: grant.allow_replace_all,
                not_before_unix: grant.not_before_unix,
                expires_at_unix: grant.expires_at_unix,
            },
        )?;
        Ok(Some(&parent.grant_digest))
    }

    fn fold_and_validate_grants(
        &self,
        root_key: &[u8; 32],
    ) -> Result<(&AspenCapabilityGrant, ZeroizingKey), AspenFabricError> {
        let mut current_mac_key = ZeroizingKey(*root_key);
        let mut prev_grant: Option<&AspenCapabilityGrant> = None;
        for (index, grant) in self.grants.iter().enumerate() {
            let expected_parent_digest = Self::validate_grant_link(index, grant, prev_grant)?;
            let expected_digest = compute_grant_digest(&GrantDigestInput {
                issuer: &grant.issuer,
                audience: &grant.audience,
                tenant_or_scope: &grant.tenant_or_scope,
                allowed_actions: &grant.allowed_actions,
                allowed_operations: &grant.allowed_operations,
                max_records: grant.max_records,
                allow_replace_all: grant.allow_replace_all,
                not_before_unix: grant.not_before_unix,
                expires_at_unix: grant.expires_at_unix,
                parent_digest: expected_parent_digest,
            });
            if expected_digest != grant.grant_digest {
                return Err(AspenFabricError::CapabilityDigestMismatch { index });
            }
            let next_mac = compute_grant_mac_bytes(
                &current_mac_key.0,
                expected_parent_digest,
                &expected_digest,
            );
            zeroize_bytes(&mut current_mac_key.0);
            current_mac_key.0 = next_mac;
            prev_grant = Some(grant);
        }
        let leaf = prev_grant.ok_or(AspenFabricError::EmptyCapabilityChain)?;
        Ok((leaf, current_mac_key))
    }

    fn verify_leaf_window_and_scope(
        &self,
        leaf: &AspenCapabilityGrant,
        opts: &CapabilityVerifyOptions<'_>,
    ) -> Result<(), AspenFabricError> {
        if opts.now_unix < leaf.not_before_unix {
            return Err(AspenFabricError::CapabilityNotYetValid {
                now_unix: opts.now_unix,
                not_before_unix: leaf.not_before_unix,
            });
        }
        if opts.now_unix > leaf.expires_at_unix {
            return Err(AspenFabricError::CapabilityExpired {
                now_unix: opts.now_unix,
                expires_at_unix: leaf.expires_at_unix,
            });
        }
        if let Some(expected_scope) = opts.expected_tenant_or_scope {
            if leaf.tenant_or_scope != expected_scope {
                return Err(AspenFabricError::CapabilityAttenuationViolation {
                    index: self.grants.len().saturating_sub(1),
                    detail: format!(
                        "tenant_or_scope `{}` does not match expected `{expected_scope}`",
                        leaf.tenant_or_scope
                    ),
                });
            }
        }
        if let Some(expected_audience) = opts.expected_audience {
            if leaf.audience != expected_audience {
                return Err(AspenFabricError::CapabilityAudienceMismatch {
                    expected: expected_audience.to_string(),
                    actual: leaf.audience.clone(),
                });
            }
        }
        Ok(())
    }

    fn verify_leaf_authorization(
        &self,
        leaf: &AspenCapabilityGrant,
        opts: &CapabilityVerifyOptions<'_>,
    ) -> Result<AspenCapabilityWitness, AspenFabricError> {
        self.verify_leaf_window_and_scope(leaf, opts)?;
        if !leaf.allowed_actions.contains(&opts.required_action) {
            return Err(AspenFabricError::CapabilityActionDenied {
                required: opts.required_action,
            });
        }
        let verified_operation = match opts.required_operation {
            Some(op) => {
                validate_identifier("required_operation", op)?;
                if !leaf.allowed_operations.contains(op) {
                    return Err(AspenFabricError::CapabilityOperationDenied {
                        required: op.to_string(),
                    });
                }
                Some(op.to_string())
            }
            None => None,
        };
        if opts.record_count > leaf.max_records {
            return Err(AspenFabricError::CapabilityRecordLimitExceeded {
                requested: opts.record_count,
                allowed: leaf.max_records,
            });
        }
        if opts.replace_all.is_required() && !leaf.allow_replace_all {
            return Err(AspenFabricError::CapabilityReplaceAllDenied);
        }
        Ok(AspenCapabilityWitness {
            tenant_or_scope: leaf.tenant_or_scope.clone(),
            leaf_issuer: leaf.issuer.clone(),
            leaf_audience: leaf.audience.clone(),
            leaf_grant_digest: leaf.grant_digest.clone(),
            verified_action: opts.required_action,
            verified_operation,
            allowed_actions: leaf.allowed_actions.clone(),
            allowed_operations: leaf.allowed_operations.clone(),
            max_records: leaf.max_records,
            allow_replace_all: leaf.allow_replace_all,
            expires_at_unix: leaf.expires_at_unix,
            chain_len: self.grants.len(),
        })
    }

    /// Verify the entire capability chain against `root_key` and the requested authorization.
    pub fn verify(
        &self,
        root_key: &[u8; 32],
        required_action: AspenActionScope,
        required_operation: Option<&str>,
        record_count: u64,
        replace_all: ReplaceAllRequirement,
        now_unix: u64,
    ) -> Result<AspenCapabilityWitness, AspenFabricError> {
        self.verify_with_options(
            root_key,
            &CapabilityVerifyOptions {
                expected_tenant_or_scope: None,
                expected_audience: None,
                required_action,
                required_operation,
                record_count,
                replace_all,
                now_unix,
            },
        )
    }

    /// Verify the capability chain and additionally assert an exact `tenant_or_scope` match.
    pub fn verify_for_scope(
        &self,
        root_key: &[u8; 32],
        expected_tenant_or_scope: &str,
        opts: &CapabilityVerifyOptions<'_>,
    ) -> Result<AspenCapabilityWitness, AspenFabricError> {
        let mut scoped = *opts;
        scoped.expected_tenant_or_scope = Some(expected_tenant_or_scope);
        self.verify_with_options(root_key, &scoped)
    }
}

/// Encode an [`AspenCapabilityChain`] as a canonical padded RFC 4648 standard base64 header value.
pub fn encode_capability_header(chain: &AspenCapabilityChain) -> Result<String, AspenFabricError> {
    let json =
        serde_json::to_vec(chain).map_err(|err| AspenFabricError::CapabilityHeaderInvalid {
            detail: format!("failed to serialize capability chain: {err}"),
        })?;
    if json.len() > MAX_CAPABILITY_HEADER_DECODED_BYTES {
        return Err(AspenFabricError::CapabilityHeaderInvalid {
            detail: format!(
                "serialized capability chain ({} bytes) exceeds maximum decoded limit ({MAX_CAPABILITY_HEADER_DECODED_BYTES})",
                json.len()
            ),
        });
    }
    let encoded = encode_base64_standard(&json);
    if encoded.len() > MAX_CAPABILITY_HEADER_ENCODED_BYTES {
        return Err(AspenFabricError::CapabilityHeaderInvalid {
            detail: format!(
                "encoded capability header ({} bytes) exceeds maximum limit ({MAX_CAPABILITY_HEADER_ENCODED_BYTES})",
                encoded.len()
            ),
        });
    }
    Ok(encoded)
}

/// Decode an `X-Aspen-Capability` header value from canonical padded standard RFC 4648 base64
/// (rejecting non-zero trailing bits) or raw JSON starting with `{`, strictly bounded.
pub fn decode_capability_header(raw: &str) -> Result<AspenCapabilityChain, AspenFabricError> {
    if raw.chars().any(char::is_control) || raw.bytes().any(|b| b.is_ascii_control()) {
        return Err(AspenFabricError::CapabilityHeaderInvalid {
            detail: "capability header must not contain control characters".to_string(),
        });
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AspenFabricError::CapabilityHeaderInvalid {
            detail: "capability header must not be empty".to_string(),
        });
    }
    if trimmed.len() > MAX_CAPABILITY_HEADER_ENCODED_BYTES {
        return Err(AspenFabricError::CapabilityHeaderInvalid {
            detail: format!(
                "encoded capability header ({} bytes) exceeds maximum limit ({MAX_CAPABILITY_HEADER_ENCODED_BYTES})",
                trimmed.len()
            ),
        });
    }
    if trimmed.starts_with('{') {
        if trimmed.len() > MAX_CAPABILITY_HEADER_DECODED_BYTES {
            return Err(AspenFabricError::CapabilityHeaderInvalid {
                detail: format!(
                    "raw JSON capability header ({} bytes) exceeds maximum decoded limit ({MAX_CAPABILITY_HEADER_DECODED_BYTES})",
                    trimmed.len()
                ),
            });
        }
        return serde_json::from_str(trimmed).map_err(|err| {
            AspenFabricError::CapabilityHeaderInvalid {
                detail: format!("invalid capability JSON: {err}"),
            }
        });
    }
    let decoded = decode_base64_standard_strict(trimmed, MAX_CAPABILITY_HEADER_DECODED_BYTES)?;
    serde_json::from_slice(&decoded).map_err(|err| AspenFabricError::CapabilityHeaderInvalid {
        detail: format!("invalid decoded capability JSON: {err}"),
    })
}

fn encode_base64_standard(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(char::from(TABLE[usize::from(b0 >> 2)]));
        out.push(char::from(
            TABLE[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))],
        ));
        if chunk.len() > 1 {
            out.push(char::from(
                TABLE[usize::from(((b1 & 0x0F) << 2) | (b2 >> 6))],
            ));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(TABLE[usize::from(b2 & 0x3F)]));
        } else {
            out.push('=');
        }
    }
    out
}

const fn base64_sextet(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_base64_quad(
    quad: &[u8; 4],
    is_last: bool,
    out: &mut Vec<u8>,
) -> Result<(), AspenFabricError> {
    let bad = |msg: &str| AspenFabricError::CapabilityHeaderInvalid {
        detail: msg.to_string(),
    };
    let v0 = base64_sextet(quad[0]).ok_or_else(|| bad("invalid base64 character"))?;
    let v1 = base64_sextet(quad[1]).ok_or_else(|| bad("invalid base64 character"))?;
    match (quad[2], quad[3]) {
        (b'=', b'=') => {
            if !is_last {
                return Err(bad("invalid base64 padding position"));
            }
            if (v1 & 0x0F) != 0 {
                return Err(bad("non-canonical base64 trailing bits before `==`"));
            }
            out.push((v0 << 2) | (v1 >> 4));
        }
        (b'=', _) => return Err(bad("invalid base64 padding position")),
        (c2, b'=') => {
            if !is_last {
                return Err(bad("invalid base64 padding position"));
            }
            let v2 = base64_sextet(c2).ok_or_else(|| bad("invalid base64 character"))?;
            if (v2 & 0x03) != 0 {
                return Err(bad("non-canonical base64 trailing bits before `=`"));
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push(((v1 & 0x0F) << 4) | (v2 >> 2));
        }
        (c2, c3) => {
            let v2 = base64_sextet(c2).ok_or_else(|| bad("invalid base64 character"))?;
            let v3 = base64_sextet(c3).ok_or_else(|| bad("invalid base64 character"))?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push(((v1 & 0x0F) << 4) | (v2 >> 2));
            out.push(((v2 & 0x03) << 6) | v3);
        }
    }
    Ok(())
}

fn decode_base64_standard_strict(
    encoded: &str,
    max_decoded_bytes: usize,
) -> Result<Vec<u8>, AspenFabricError> {
    let raw = encoded.as_bytes();
    if raw.is_empty() || !raw.len().is_multiple_of(4) {
        return Err(AspenFabricError::CapabilityHeaderInvalid {
            detail:
                "base64 capability header must be non-empty and padded to a multiple of 4 bytes"
                    .to_string(),
        });
    }
    let pad = if raw.ends_with(b"==") {
        2
    } else if raw.ends_with(b"=") {
        1
    } else {
        0
    };
    let decoded_len = (raw.len() / 4) * 3 - pad;
    if decoded_len > max_decoded_bytes {
        return Err(AspenFabricError::CapabilityHeaderInvalid {
            detail: format!(
                "decoded base64 capability header ({decoded_len} bytes) exceeds maximum ({max_decoded_bytes})"
            ),
        });
    }
    let mut out = Vec::with_capacity(decoded_len);
    let (quads, _) = raw.as_chunks::<4>();
    let total_quads = quads.len();
    for (q_idx, quad) in quads.iter().enumerate() {
        decode_base64_quad(quad, q_idx + 1 == total_quads, &mut out)?;
    }
    Ok(out)
}

fn check_monotonic_identity_and_window(
    index: usize,
    parent: &AspenCapabilityGrant,
    child: &AttenuationCheckInput<'_>,
) -> Result<(), AspenFabricError> {
    let err = |detail: String| AspenFabricError::CapabilityAttenuationViolation { index, detail };
    if child.issuer != parent.audience {
        return Err(err(format!(
            "child issuer `{}` must equal parent audience `{}`",
            child.issuer, parent.audience
        )));
    }
    if IrohEndpointIdHex::parse(parent.audience.as_str()).is_ok()
        && child.audience != parent.audience
    {
        return Err(err(format!(
            "peer-bound parent audience `{}` cannot be attenuated to `{}`",
            parent.audience, child.audience
        )));
    }
    if child.tenant_or_scope != parent.tenant_or_scope {
        return Err(err(format!(
            "child tenant_or_scope `{}` must equal parent `{}`",
            child.tenant_or_scope, parent.tenant_or_scope
        )));
    }
    if child.expires_at_unix > parent.expires_at_unix {
        return Err(err(format!(
            "child expires_at_unix ({}) exceeds parent ({})",
            child.expires_at_unix, parent.expires_at_unix
        )));
    }
    if child.not_before_unix < parent.not_before_unix {
        return Err(err(format!(
            "child not_before_unix ({}) precedes parent ({})",
            child.not_before_unix, parent.not_before_unix
        )));
    }
    Ok(())
}

fn check_monotonic_attenuation(
    index: usize,
    parent: &AspenCapabilityGrant,
    child: &AttenuationCheckInput<'_>,
) -> Result<(), AspenFabricError> {
    check_monotonic_identity_and_window(index, parent, child)?;
    let err = |detail: String| AspenFabricError::CapabilityAttenuationViolation { index, detail };
    if !child.allowed_actions.is_subset(&parent.allowed_actions) {
        return Err(err(
            "child allowed_actions is not a subset of parent allowed_actions".to_string(),
        ));
    }
    if !child
        .allowed_operations
        .is_subset(&parent.allowed_operations)
    {
        return Err(err(
            "child allowed_operations is not a subset of parent allowed_operations".to_string(),
        ));
    }
    if child.max_records > parent.max_records {
        return Err(err(format!(
            "child max_records ({}) exceeds parent ({})",
            child.max_records, parent.max_records
        )));
    }
    if child.allow_replace_all && !parent.allow_replace_all {
        return Err(err(
            "child cannot escalate allow_replace_all from false to true".to_string(),
        ));
    }
    Ok(())
}

fn compute_grant_digest(input: &GrantDigestInput<'_>) -> Blake3Hex {
    let mut buf = Vec::with_capacity(256);
    push_str(&mut buf, "aspen.capability-grant.v1");
    push_str(&mut buf, ASPEN_CAPABILITY_SCHEMA_V1);
    push_str(&mut buf, input.issuer);
    push_str(&mut buf, input.audience);
    push_str(&mut buf, input.tenant_or_scope);
    push_u64(
        &mut buf,
        u64::try_from(input.allowed_actions.len()).unwrap_or(u64::MAX),
    );
    for action in input.allowed_actions {
        push_str(&mut buf, action.as_str());
    }
    push_u64(
        &mut buf,
        u64::try_from(input.allowed_operations.len()).unwrap_or(u64::MAX),
    );
    for op in input.allowed_operations {
        push_str(&mut buf, op);
    }
    push_u64(&mut buf, input.max_records);
    push_flag(&mut buf, input.allow_replace_all);
    push_u64(&mut buf, input.not_before_unix);
    push_u64(&mut buf, input.expires_at_unix);
    push_opt_str(&mut buf, input.parent_digest.map(Blake3Hex::as_str));
    blake3_hash(&buf)
}

fn build_grant_mac_preimage(
    parent_digest: Option<&Blake3Hex>,
    grant_digest: &Blake3Hex,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(192);
    push_str(&mut buf, "aspen.capability-mac.v1");
    push_str(&mut buf, ASPEN_CAPABILITY_SCHEMA_V1);
    push_opt_str(&mut buf, parent_digest.map(Blake3Hex::as_str));
    push_str(&mut buf, grant_digest.as_str());
    buf
}

fn compute_grant_mac_bytes(
    key: &[u8; 32],
    parent_digest: Option<&Blake3Hex>,
    grant_digest: &Blake3Hex,
) -> [u8; 32] {
    let buf = build_grant_mac_preimage(parent_digest, grant_digest);
    blake3_keyed_hash_bytes(key, &buf)
}

fn compute_grant_mac(
    key: &[u8; 32],
    parent_digest: Option<&Blake3Hex>,
    grant_digest: &Blake3Hex,
) -> Blake3Hex {
    Blake3Hex::from_bytes(&compute_grant_mac_bytes(key, parent_digest, grant_digest))
}

// ---------------------------------------------------------------------------
// 4. Content-Addressed Prolly World Commit & O(Delta) Structural Diff
// ---------------------------------------------------------------------------

/// A content-defined Prolly bucket storing only key -> BLAKE3 value digests (never raw PII).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProllyBucket {
    pub bucket_digest: Blake3Hex,
    pub min_key: String,
    pub max_key: String,
    pub entry_count: u64,
    pub entries: BTreeMap<String, Blake3Hex>,
}

/// Content-addressed world commit organized into deterministic content-defined Prolly buckets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProllyWorldCommit {
    pub schema_version: String,
    pub branch_name: String,
    pub parent_commit: Option<Blake3Hex>,
    pub buckets: Vec<ProllyBucket>,
    pub total_entries: u64,
    pub world_root: Blake3Hex,
}

/// Result of an O(Delta) structural diff between two [`ProllyWorldCommit`] snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProllyWorldDiff {
    pub left_world_root: Blake3Hex,
    pub right_world_root: Blake3Hex,
    pub buckets_skipped: u64,
    pub buckets_compared: u64,
    pub added_keys: BTreeSet<String>,
    pub removed_keys: BTreeSet<String>,
    pub modified_keys: BTreeSet<String>,
    pub diff_digest: Blake3Hex,
}

impl ProllyWorldCommit {
    /// Build a content-addressed Prolly world commit from raw key-value bytes.
    ///
    /// Every raw value is immediately hashed with BLAKE3 so the commit never retains raw PII.
    pub fn from_entries(
        branch_name: impl Into<String>,
        parent_commit: Option<Blake3Hex>,
        entries: &BTreeMap<String, Vec<u8>>,
    ) -> Result<Self, AspenFabricError> {
        let hashed: BTreeMap<String, Blake3Hex> = entries
            .iter()
            .map(|(key, value)| (key.clone(), blake3_hash(value)))
            .collect();
        Self::from_hashed_entries(branch_name, parent_commit, &hashed)
    }

    /// Build a content-addressed Prolly world commit from pre-hashed [`Blake3Hex`] values.
    pub fn from_hashed_entries(
        branch_name: impl Into<String>,
        parent_commit: Option<Blake3Hex>,
        entries: &BTreeMap<String, Blake3Hex>,
    ) -> Result<Self, AspenFabricError> {
        let branch_name = branch_name.into();
        validate_identifier("branch_name", &branch_name)?;
        let buckets = partition_prolly_buckets(entries)?;
        let total_entries = u64::try_from(entries.len()).unwrap_or(u64::MAX);
        let world_root = compute_prolly_world_root(
            &branch_name,
            parent_commit.as_ref(),
            total_entries,
            &buckets,
        );
        Ok(Self {
            schema_version: ASPEN_PROLLY_WORLD_SCHEMA_V1.to_string(),
            branch_name,
            parent_commit,
            buckets,
            total_entries,
            world_root,
        })
    }

    /// Create a copy-on-write branch referencing `self.world_root` as `parent_commit`.
    pub fn fork_branch(&self, new_branch: &str) -> Result<Self, AspenFabricError> {
        self.verify_integrity()?;
        validate_identifier("branch_name", new_branch)?;
        let parent_commit = Some(self.world_root.clone());
        let world_root = compute_prolly_world_root(
            new_branch,
            parent_commit.as_ref(),
            self.total_entries,
            &self.buckets,
        );
        Ok(Self {
            schema_version: ASPEN_PROLLY_WORLD_SCHEMA_V1.to_string(),
            branch_name: new_branch.to_string(),
            parent_commit,
            buckets: self.buckets.clone(),
            total_entries: self.total_entries,
            world_root,
        })
    }

    /// Verify bucket ordering, bucket digests, entry counts, and the overall `world_root`.
    pub fn verify_integrity(&self) -> Result<(), AspenFabricError> {
        if self.schema_version != ASPEN_PROLLY_WORLD_SCHEMA_V1 {
            return Err(AspenFabricError::InvalidSchemaVersion {
                expected: ASPEN_PROLLY_WORLD_SCHEMA_V1,
                actual: self.schema_version.clone(),
            });
        }
        validate_identifier("branch_name", &self.branch_name)?;
        if self.buckets.len() > MAX_PROLLY_BUCKETS {
            return Err(AspenFabricError::ProllyWorldCorrupted {
                detail: format!(
                    "bucket count ({}) exceeds maximum ({MAX_PROLLY_BUCKETS})",
                    self.buckets.len()
                ),
            });
        }
        let mut total_entries = 0u64;
        let mut prev_max: Option<&str> = None;
        for (idx, bucket) in self.buckets.iter().enumerate() {
            verify_single_prolly_bucket(idx, bucket, prev_max)?;
            total_entries = total_entries
                .checked_add(bucket.entry_count)
                .ok_or_else(|| AspenFabricError::ProllyWorldCorrupted {
                    detail: "total_entries overflows u64".to_string(),
                })?;
            prev_max = Some(bucket.max_key.as_str());
        }
        if total_entries != self.total_entries {
            return Err(AspenFabricError::ProllyWorldCorrupted {
                detail: format!(
                    "sum of bucket entry_count ({total_entries}) != total_entries ({})",
                    self.total_entries
                ),
            });
        }
        let expected_root = compute_prolly_world_root(
            &self.branch_name,
            self.parent_commit.as_ref(),
            self.total_entries,
            &self.buckets,
        );
        if expected_root != self.world_root {
            return Err(AspenFabricError::ProllyWorldCorrupted {
                detail: "world_root digest mismatch".to_string(),
            });
        }
        Ok(())
    }

    /// Compute an O(Delta) structural diff from `self` to `right`.
    #[must_use]
    pub fn diff(&self, right: &Self) -> ProllyWorldDiff {
        diff_world_commits(self, right)
    }

    /// Verify both commits' integrity fail-closed before computing an O(Delta) structural diff.
    pub fn try_diff(&self, right: &Self) -> Result<ProllyWorldDiff, AspenFabricError> {
        try_diff_world_commits(self, right)
    }
}

/// Verify both [`ProllyWorldCommit`] snapshots fail-closed before computing an O(Delta) diff.
pub fn try_diff_world_commits(
    left: &ProllyWorldCommit,
    right: &ProllyWorldCommit,
) -> Result<ProllyWorldDiff, AspenFabricError> {
    left.verify_integrity()?;
    right.verify_integrity()?;
    Ok(diff_world_commits(left, right))
}

/// Compute an O(Delta) structural diff between two [`ProllyWorldCommit`] snapshots.
///
/// Buckets with identical `bucket_digest` are skipped in O(1) without descending into
/// their entries; only buckets whose digest differs are inspected.
#[must_use]
pub fn diff_world_commits(left: &ProllyWorldCommit, right: &ProllyWorldCommit) -> ProllyWorldDiff {
    let (buckets_skipped, buckets_compared, changed_left, changed_right) =
        collect_changed_bucket_entries(left, right);
    let mut added_keys = BTreeSet::new();
    let mut removed_keys = BTreeSet::new();
    let mut modified_keys = BTreeSet::new();
    for (&key, &left_digest) in &changed_left {
        match changed_right.get(key) {
            None => {
                removed_keys.insert(key.to_string());
            }
            Some(&right_digest) if left_digest != right_digest => {
                modified_keys.insert(key.to_string());
            }
            Some(_) => {}
        }
    }
    for &key in changed_right.keys() {
        if !changed_left.contains_key(key) {
            added_keys.insert(key.to_string());
        }
    }
    let diff_digest = compute_prolly_diff_digest(
        &left.world_root,
        &right.world_root,
        &added_keys,
        &removed_keys,
        &modified_keys,
    );
    ProllyWorldDiff {
        left_world_root: left.world_root.clone(),
        right_world_root: right.world_root.clone(),
        buckets_skipped,
        buckets_compared,
        added_keys,
        removed_keys,
        modified_keys,
        diff_digest,
    }
}

fn partition_prolly_buckets(
    entries: &BTreeMap<String, Blake3Hex>,
) -> Result<Vec<ProllyBucket>, AspenFabricError> {
    let mut buckets = Vec::new();
    let mut current = BTreeMap::new();
    for (key, value_digest) in entries {
        if key.chars().any(char::is_control) || key.bytes().any(|b| b.is_ascii_control()) {
            return Err(AspenFabricError::ProllyWorldCorrupted {
                detail: "entry key must not contain control characters".to_string(),
            });
        }
        current.insert(key.clone(), value_digest.clone());
        if is_prolly_boundary(key) || current.len() >= PROLLY_MAX_BUCKET_ENTRIES {
            buckets.push(seal_prolly_bucket(current));
            if buckets.len() > MAX_PROLLY_BUCKETS {
                return Err(AspenFabricError::ProllyWorldCorrupted {
                    detail: format!("bucket count exceeds maximum ({MAX_PROLLY_BUCKETS})"),
                });
            }
            current = BTreeMap::new();
        }
    }
    if !current.is_empty() {
        buckets.push(seal_prolly_bucket(current));
        if buckets.len() > MAX_PROLLY_BUCKETS {
            return Err(AspenFabricError::ProllyWorldCorrupted {
                detail: format!(
                    "bucket count ({}) exceeds maximum ({MAX_PROLLY_BUCKETS})",
                    buckets.len()
                ),
            });
        }
    }
    Ok(buckets)
}

fn verify_single_prolly_bucket(
    idx: usize,
    bucket: &ProllyBucket,
    prev_max: Option<&str>,
) -> Result<(), AspenFabricError> {
    let corrupted = |detail: String| AspenFabricError::ProllyWorldCorrupted { detail };
    if bucket.entries.len() > PROLLY_MAX_BUCKET_ENTRIES {
        return Err(corrupted(format!(
            "bucket {idx} has {} entries, exceeding maximum ({PROLLY_MAX_BUCKET_ENTRIES})",
            bucket.entries.len()
        )));
    }
    for key in bucket.entries.keys() {
        if key.chars().any(char::is_control) || key.bytes().any(|b| b.is_ascii_control()) {
            return Err(corrupted(format!(
                "bucket {idx} contains entry key with control characters"
            )));
        }
    }
    let (first_key, _) = bucket
        .entries
        .first_key_value()
        .ok_or_else(|| corrupted(format!("bucket {idx} is empty")))?;
    let (last_key, _) = bucket
        .entries
        .last_key_value()
        .ok_or_else(|| corrupted(format!("bucket {idx} is empty")))?;
    if bucket.min_key != *first_key || bucket.max_key != *last_key {
        return Err(corrupted(format!(
            "bucket {idx} min_key/max_key do not match entries bounds"
        )));
    }
    if let Some(prev) = prev_max {
        if prev >= bucket.min_key.as_str() {
            return Err(corrupted(format!(
                "bucket {idx} min_key `{}` is not strictly greater than previous max_key `{prev}`",
                bucket.min_key
            )));
        }
    }
    if bucket.entry_count != u64::try_from(bucket.entries.len()).unwrap_or(u64::MAX) {
        return Err(corrupted(format!(
            "bucket {idx} entry_count ({}) != entries.len() ({})",
            bucket.entry_count,
            bucket.entries.len()
        )));
    }
    let expected = compute_prolly_bucket_digest(&bucket.min_key, &bucket.max_key, &bucket.entries);
    if expected != bucket.bucket_digest {
        return Err(corrupted(format!("bucket {idx} digest mismatch")));
    }
    Ok(())
}

type ChangedBucketEntries<'a> = (
    u64,
    u64,
    BTreeMap<&'a str, &'a Blake3Hex>,
    BTreeMap<&'a str, &'a Blake3Hex>,
);

fn collect_changed_bucket_entries<'a>(
    left: &'a ProllyWorldCommit,
    right: &'a ProllyWorldCommit,
) -> ChangedBucketEntries<'a> {
    let left_digests: BTreeSet<&Blake3Hex> =
        left.buckets.iter().map(|b| &b.bucket_digest).collect();
    let right_digests: BTreeSet<&Blake3Hex> =
        right.buckets.iter().map(|b| &b.bucket_digest).collect();
    let mut skipped = 0u64;
    let mut compared = 0u64;
    let mut changed_left = BTreeMap::new();
    let mut changed_right = BTreeMap::new();
    for bucket in &left.buckets {
        if right_digests.contains(&bucket.bucket_digest) {
            skipped = skipped.saturating_add(1);
        } else {
            compared = compared.saturating_add(1);
            changed_left.extend(bucket.entries.iter().map(|(k, v)| (k.as_str(), v)));
        }
    }
    for bucket in &right.buckets {
        if !left_digests.contains(&bucket.bucket_digest) {
            compared = compared.saturating_add(1);
            changed_right.extend(bucket.entries.iter().map(|(k, v)| (k.as_str(), v)));
        }
    }
    (skipped, compared, changed_left, changed_right)
}

fn is_prolly_boundary(key: &str) -> bool {
    let mut buf = Vec::with_capacity(32 + key.len());
    push_str(&mut buf, "aspen.prolly.boundary.v1");
    push_str(&mut buf, key);
    let digest = blake3_hash_bytes(&buf);
    let roll = u16::from_le_bytes([digest[0], digest[1]]);
    (roll & PROLLY_BOUNDARY_MASK) == 0
}

fn seal_prolly_bucket(entries: BTreeMap<String, Blake3Hex>) -> ProllyBucket {
    let min_key = entries
        .first_key_value()
        .map_or_else(String::new, |(k, _)| k.clone());
    let max_key = entries
        .last_key_value()
        .map_or_else(String::new, |(k, _)| k.clone());
    let entry_count = u64::try_from(entries.len()).unwrap_or(u64::MAX);
    let bucket_digest = compute_prolly_bucket_digest(&min_key, &max_key, &entries);
    ProllyBucket {
        bucket_digest,
        min_key,
        max_key,
        entry_count,
        entries,
    }
}

fn compute_prolly_bucket_digest(
    min_key: &str,
    max_key: &str,
    entries: &BTreeMap<String, Blake3Hex>,
) -> Blake3Hex {
    let mut buf = Vec::with_capacity(128 + entries.len() * 80);
    push_str(&mut buf, "aspen.prolly.bucket.v1");
    push_str(&mut buf, min_key);
    push_str(&mut buf, max_key);
    push_u64(&mut buf, u64::try_from(entries.len()).unwrap_or(u64::MAX));
    for (k, v) in entries {
        push_str(&mut buf, k);
        push_str(&mut buf, v.as_str());
    }
    blake3_hash(&buf)
}

fn compute_prolly_world_root(
    branch_name: &str,
    parent_commit: Option<&Blake3Hex>,
    total_entries: u64,
    buckets: &[ProllyBucket],
) -> Blake3Hex {
    let mut buf = Vec::with_capacity(128 + buckets.len() * 72);
    push_str(&mut buf, "aspen.prolly.world.v1");
    push_str(&mut buf, ASPEN_PROLLY_WORLD_SCHEMA_V1);
    push_str(&mut buf, branch_name);
    push_opt_str(&mut buf, parent_commit.map(Blake3Hex::as_str));
    push_u64(&mut buf, total_entries);
    push_u64(&mut buf, u64::try_from(buckets.len()).unwrap_or(u64::MAX));
    for bucket in buckets {
        push_str(&mut buf, bucket.bucket_digest.as_str());
    }
    blake3_hash(&buf)
}

fn compute_prolly_diff_digest(
    left_world_root: &Blake3Hex,
    right_world_root: &Blake3Hex,
    added_keys: &BTreeSet<String>,
    removed_keys: &BTreeSet<String>,
    modified_keys: &BTreeSet<String>,
) -> Blake3Hex {
    let mut buf = Vec::with_capacity(256);
    push_str(&mut buf, "aspen.prolly.diff.v1");
    push_str(&mut buf, left_world_root.as_str());
    push_str(&mut buf, right_world_root.as_str());
    push_u64(
        &mut buf,
        u64::try_from(added_keys.len()).unwrap_or(u64::MAX),
    );
    for k in added_keys {
        push_str(&mut buf, k);
    }
    push_u64(
        &mut buf,
        u64::try_from(removed_keys.len()).unwrap_or(u64::MAX),
    );
    for k in removed_keys {
        push_str(&mut buf, k);
    }
    push_u64(
        &mut buf,
        u64::try_from(modified_keys.len()).unwrap_or(u64::MAX),
    );
    for k in modified_keys {
        push_str(&mut buf, k);
    }
    blake3_hash(&buf)
}
